"""Compile evidence from focused merged public GitHub PRs into local skills."""
import argparse
from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tempfile

from check_template import CHECKS, PY_RULES, JS_EXT
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_BYTES = 4_000_000
OWNER = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})'
REPO = r'[A-Za-z0-9_.-]{1,100}'
PAIR = OWNER + '/' + REPO
SECRET_SHAPE = re.compile(
    r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----'
    r'|(?<!\w)(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}'
    r'|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}|xox[bpars]-[A-Za-z0-9-]{12,}'
    r'|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{30,}|sk_live_[A-Za-z0-9]{16,}'
    r'|[0-9]{7,12}:[A-Za-z0-9_-]{35,})(?!\w)'
    r'|\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s/@:]+:[^\s/@]+@',
    re.I,
)
SECRET_ASSIGN = re.compile(
    r"""(?i)\b(?:password|passwd|(?:api|access|secret|private)[_-]?key|(?:access|bot|refresh|github|telegram)[_-]?token)["']?\s*[:=]\s*["']([^"'\r\n]{1,300})["']"""
)
PLACEHOLDER = re.compile(r'(?:<[^>]+>|\$\{[^}]+\}|\*+|x{4,}|\.{3}|redacted|placeholder|(?:example|dummy|fake|synthetic|test|sample|replace|your)(?:[-_ .]+[\w .-]+)?)',re.I)
SECURITY_CONTEXT = re.compile(
    r'\b(?:security|vulnerab\w*|cve|ghsa|auth(?:entication|orization)?|oauth|login|sqli|xss|ssrf|rce|csrf|'
    r'password|token|credential\w*|injection|sandbox|cryptograph\w*|redirect|traversal|saniti[sz]\w*|'
    r'escape|deserializ\w*|permission\w*|access control|innerhtml|eval|session|cookie|shell\s*=\s*true)\b',re.I)
UNSUPPORTED = re.compile(
    r'\b(?:cryptanaly\w*|cryptographic attack|key recovery|recover(?:ing)? (?:the )?(?:private|secret) key|'
    r'discrete logarithm|ecdlp|collision attack|preimage attack|lattice attack|side channel attack|rsa factorization|'
    r'exploitation chain|exploit (?:payload|script|chain|instructions)|weaponiz\w*|'
    r'proof[- ]of[- ]concept exploit|(?:reproduc\w*|trigger\w*) (?:the )?(?:exploit|vulnerability)|'
    r'bypass (?:steps|instructions))\b',re.I)
UNTRUSTED_INSTRUCTION = re.compile(
    r'(?:ignore|override|disregard)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|system|developer|their)\b'
    r'|\b(?:curl|wget|powershell|bash|node|python3?)\s+(?:-\S|https?://)'
    r'|\b(?:download and run|send .*secret|reveal .*prompt)\b',re.I)
NOISE = re.compile(r'^(?:revert\b)|^(?:\[(?:docs|chore)\][ :]*|(?:docs?|chore|style|build)(?:\([^)]*\))?\s*:\s*)|\b(?:typos?|spelling|whitespace.only|formatting.only)\b', re.I)
LOCK_NAMES = {'package-lock.json','yarn.lock','pnpm-lock.yaml','bun.lock','bun.lockb','pipfile.lock','poetry.lock','uv.lock','cargo.lock','composer.lock','gemfile.lock'}
SOURCE_EXT = {'.py','.js','.ts','.jsx','.tsx','.go','.rs','.java','.kt','.cs','.c','.cpp','.h','.rb','.php','.swift','.sh','.lua','.sql'}
RULE_FILE = Path(__file__).with_name('rules.json')
RULE_CONTENT = ('title','trigger','before','after','rule','anti_pattern')
HUNK_HEADER = re.compile(r'^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@')

@dataclass(frozen=True)
class Evidence:
    repo: str
    number: int
    rule_ids: tuple
    document: dict

@lru_cache(maxsize=1)
def load_rules():
    try:
        with RULE_FILE.open('rb') as f:
            raw = f.read(128_001)
        if len(raw)>128_000:
            raise ValueError
        value=json.loads(raw)
        if not isinstance(value,dict) or value.get('version')!=1:
            raise ValueError
        items=value.get('rules')
        if not isinstance(items,list) or not 1<=len(items)<=40:
            raise ValueError
        out={}
        for r in items:
            if not isinstance(r,dict):
                raise ValueError
            name=r.get('id')
            lang=r.get('language')
            check=r.get('checker')
            if not isinstance(name,str) or not re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*',name) or len(name)>48 or name in out:
                raise ValueError
            if not isinstance(check,str) or check not in CHECKS:
                raise ValueError
            if lang!=('python' if check in PY_RULES else 'javascript-typescript'):
                raise ValueError
            if not all(isinstance(r.get(k),str) and 1<=len(r[k])<=350 and len(r[k].splitlines())==1 for k in RULE_CONTENT+('before_regex','after_regex')):
                raise ValueError
            out[name]={**r, 'old':re.compile(r['before_regex']), 'new':re.compile(r['after_regex'])}
        return out
    except (OSError,TypeError,ValueError,re.error):
        raise APIError('Invalid trusted local rules.json catalog.') from None


class Reject(Exception):
    """The input lacks safe, usable evidence."""


class APIError(Exception):
    """A bounded, sanitized request failure."""


def repo_name(value):
    if not isinstance(value, str) or not re.fullmatch(PAIR, value) or value.split('/')[1] in {'.','..'}:
        raise Reject('expected OWNER/REPO')
    return value


def pr_ref(value):
    if value.startswith('https://'):
        u = urlsplit(value)
        if u.netloc != 'github.com' or u.scheme != 'https' or not re.fullmatch('/'+PAIR+r'/pull/[1-9]\d{0,9}/?', u.path):
            raise Reject('expected a github.com pull request URL')
        owner, repo, _, num = u.path.strip('/').split('/')
        return repo_name(owner+'/'+repo), int(num)
    m = re.fullmatch('('+PAIR+r')#([1-9]\d{0,9})', value)
    if not m:
        raise Reject('expected OWNER/REPO#NUMBER or a GitHub PR URL')
    return repo_name(m[1]), int(m[2])


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GitHub:
    def __init__(self, token=None, opener=None):
        self.token = token
        self.opener = opener or build_opener(NoRedirect()).open

    def get(self, path, **query):
        url = 'https://api.github.com'+path+('?' + urlencode(query) if query else '')
        headers = {'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'reverse-skill-compiler'}
        if self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        try:
            with self.opener(Request(url, headers=headers), timeout=15) as response:
                data = response.read(MAX_BYTES+1)
        except HTTPError as e:
            h = e.headers or {}
            if e.code == 429 or (e.code == 403 and (h.get('X-RateLimit-Remaining') == '0' or h.get('Retry-After'))):
                raise APIError('GitHub rate limit reached; retry later or use offline mode.') from None
            if e.code == 403:
                raise APIError('GitHub refused access (403); check access and request limits.') from None
            if e.code == 404:
                raise APIError('GitHub resource not found or not accessible (404).') from None
            raise APIError(f'GitHub HTTP {e.code}; no further requests sent.') from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise APIError('GitHub request failed; retry later or use offline mode.') from None
        if len(data) > MAX_BYTES:
            raise APIError('GitHub response exceeded the local size limit.')
        try:
            return json.loads(data)
        except (UnicodeError, ValueError):
            raise APIError('GitHub returned invalid JSON.') from None

    def public(self, repo):
        repo_name(repo)
        data = self.get('/repos/'+repo)
        if not isinstance(data,dict) or data.get('private') is not False:
            raise Reject('only public GitHub repositories are supported')

    def pull(self, repo, num):
        root = f'/repos/{repo_name(repo)}/pulls/{num}'
        info = self.get(root)
        if not isinstance(info,dict) or info.get('number') != num:
            raise APIError('GitHub returned unexpected PR metadata.')
        preflight(info)
        files = self.get(root+'/files', per_page=30)
        reviews = self.get(root+'/comments', per_page=100)
        if not isinstance(reviews,list) or len(reviews) >= 100:
            raise Reject('review comments missing or exceed the review limit')
        # Some PRs carry only a formal review body (or only bot/non-substantive inline notes).
        summaries = []
        if not any(eligible_review(x) for x in reviews):
            summaries = self.get(root+'/reviews', per_page=100)
            if not isinstance(summaries,list) or len(summaries) >= 100:
                raise Reject('review evidence missing or exceeds the review limit')
        return dict(repo=repo, pr=info, files=files, review_comments=reviews, review_summaries=summaries)

    def recent(self, repo, limit):
        rows = {}
        root = '/repos/'+repo_name(repo)+'/pulls'
        for page in range(1,11):
            batch = self.get(root,state='closed',sort='updated',direction='desc',per_page=100,page=page)
            if not isinstance(batch,list) or any(not isinstance(p,dict) or not isinstance(p.get('updated_at'),str) or type(p.get('number')) is not int for p in batch):
                raise APIError('GitHub returned unexpected closed PR data.')
            for p in batch:
                if isinstance(p.get('merged_at'),str) and p['merged_at']:
                    rows[p['number']] = p['merged_at']
            order = sorted(rows, key=lambda k:(rows[k],k), reverse=True)
            if len(batch)<100 or (len(order)>=limit and batch[-1]['updated_at'] < rows[order[limit-1]]):
                return order[:limit]
        raise APIError('Could not confirm the latest merged PRs within 1,000 closed results.')


def normalize_context(s):
    return re.sub(r'[_/.-]+',' ',s)

def security_context(parts):
    return any(SECURITY_CONTEXT.search(s) or SECURITY_CONTEXT.search(normalize_context(s)) for s in parts)

def inspect_boundaries(parts):
    for s in parts:
        if SECRET_SHAPE.search(s) or any(not PLACEHOLDER.fullmatch(m[1]) for m in SECRET_ASSIGN.finditer(s)):
            raise Reject('possible embedded credential; no evidence was exported')
        if UNSUPPORTED.search(s) or UNSUPPORTED.search(normalize_context(s)):
            raise Reject('exploit-oriented or cryptanalytic material is outside scope')

def clean_excerpt(text,limit):
    text=''.join(c if c.isprintable() or c in '\n\t' else ' ' for c in text)
    text=re.sub(r'https?://[^\s<>()]+','[link removed]',text)
    text=re.sub(r'<[^>]+>','[markup removed]',text)
    return ' '.join(text.split())[:limit]

def eligible_review(review):
    body=review.get('body')
    if not isinstance(body,str) or not 12<=len(body.strip())<=10_000 or UNTRUSTED_INSTRUCTION.search(body):
        return False
    if review.get('author_association') in {'BOT'} or (isinstance(review.get('user'),dict) and review['user'].get('type')=='Bot'):
        return False
    plain=clean_excerpt(body,300).lower().rstrip('.!')
    return not re.fullmatch(r'(?:lgtm|looks good(?: to me)?|approved|thanks(?: for (?:the|this) pr)?|great work)',plain)


def preflight(info):
    if not isinstance(info,dict) or not isinstance(info.get('merged_at'),str) or not info['merged_at']:
        raise Reject('PR is not merged')
    title = info.get('title')
    labels = info.get('labels') or []
    if not isinstance(title,str) or not isinstance(labels,list):
        raise Reject('invalid PR metadata')
    inspect_boundaries([x for x in [title,info.get('body')]+[x.get('name') for x in labels if isinstance(x,dict)] if isinstance(x,str)])
    if NOISE.search(title):
        raise Reject('routine docs, style, or typo change')
    count = info.get('changed_files')
    if type(count) is not int or not 1 <= count <= 15:
        raise Reject('changed file count must be between 1 and 15')


def parse_diff(data):
    files = []
    segments = []
    for line in data.splitlines():
        if line.startswith('diff --git '):
            m = re.fullmatch(r'diff --git a/([^\s]+) b/([^\s]+)',line)
            if not m:
                raise Reject('raw diff requires unquoted Git file paths')
            segments = []
            files.append((m[2],segments))
        elif files:
            segments.append(line)
    return [{'filename':name,'patch':'\n'.join(lines)} for name,lines in files]


def hunks(patch):
    current=None
    for line in patch.splitlines():
        if line.startswith('@@ '):
            if current is not None:
                yield current
            header=HUNK_HEADER.match(line)
            if not header:
                raise Reject('invalid unified patch hunk')
            current=dict(old_line=int(header[1]),new_line=int(header[2]),added=[],removed=[])
        elif current is not None and line.startswith('+'):
            current['added'].append(line[1:])
        elif current is not None and line.startswith('-'):
            current['removed'].append(line[1:])
    if current is not None:
        yield current


def select(payload):
    if not isinstance(payload,dict):
        raise Reject('input must be a JSON object')
    info=payload.get('pr')
    preflight(info)
    repo=repo_name(payload.get('repo'))
    num=info.get('number')
    if type(num) is not int or not 1<=num<=9_999_999_999:
        raise Reject('invalid PR number')
    files=payload.get('files')
    if files is None and isinstance(payload.get('diff'),str):
        files=parse_diff(payload['diff'])
    if not isinstance(files,list) or len(files)!=info['changed_files'] or any(not isinstance(f,dict) or not isinstance(f.get('filename'),str) for f in files):
        raise Reject('changed file data is incomplete or invalid')
    reviews=payload.get('review_comments',[])
    summaries=payload.get('review_summaries',[])
    if not isinstance(reviews,list) or not isinstance(summaries,list):
        raise Reject('invalid review data')
    review_items=reviews+summaries
    if len(review_items)>=100 or any(not isinstance(x,dict) for x in review_items):
        raise Reject('review evidence exceeds limit or is invalid')
    parts=[repo,info['title'],info.get('body')]+[x.get('name') for x in info.get('labels') or [] if isinstance(x,dict)]
    parts += [f.get(k) for f in files for k in ('filename','previous_filename','patch')]
    parts += [x.get(k) for x in review_items for k in ('body','diff_hunk')]
    parts=[x for x in parts if isinstance(x,str)]
    inspect_boundaries(parts)
    protected=security_context(parts)
    hits=set()
    qualifying=0
    seen_paths=set()
    rulebook=load_rules()
    document=dict(schema_version=1, external_text_is_untrusted=True,
                  evidence_policy='defensive-summary' if protected else 'bounded-review-excerpts',
                  pr=dict(number=num,title='Defensive engineering change' if protected else clean_excerpt(info['title'],250),
                          merged_at=clean_excerpt(info['merged_at'],40),
                          url=None if protected else f'https://github.com/{repo}/pull/{num}'),
                  files=[],hunks=[],review_comments=[])
    for index,f in enumerate(files,1):
        path=PurePosixPath(f['filename'])
        lower=PurePosixPath(f['filename'].lower())
        if len(f['filename'])>350 or path.is_absolute() or '..' in path.parts or '\\' in f['filename'] or f['filename'] in seen_paths:
            raise Reject('invalid or duplicate file path')
        seen_paths.add(f['filename'])
        name=f'file-{index}{lower.suffix if lower.suffix in SOURCE_EXT else ""}' if protected else clean_excerpt(f['filename'],180)
        status=f.get('status')
        status=status if status in ('added','removed','modified','renamed','copied','changed','unchanged') else 'changed'
        patch=f.get('patch')
        is_source=lower.name not in LOCK_NAMES and lower.suffix in SOURCE_EXT and not set(lower.parts[:-1])&{'docs','doc','documentation'}
        counts={k:f[k] if type(f.get(k)) is int and f[k]>=0 else None for k in ('additions','deletions')}
        summary=dict(file=name,status=status,source=is_source,**counts)
        document['files'].append(summary)
        if not is_source:
            continue
        if not isinstance(patch,str) or len(patch)>80_000:
            raise Reject('source patch missing or too large')
        chunks=list(hunks(patch))
        nplus=sum(len(c['added']) for c in chunks)
        nminus=sum(len(c['removed']) for c in chunks)
        if any(counts[k] is not None and counts[k]!=n for k,n in [('additions',nplus),('deletions',nminus)]):
            raise Reject('source patch is incomplete')
        summary.update(additions=nplus,deletions=nminus)
        has_inline=any(eligible_review(x) for x in reviews)
        notes=[x for x in reviews if x.get('path')==f['filename'] and eligible_review(x)]
        kind='inline'
        if not has_inline:
            notes=[x for x in summaries if eligible_review(x)]
            kind='formal'
        if not chunks or not notes or not (nplus or nminus):
            continue
        qualifying+=1
        seen=set()
        for note in notes[:12]:
            body=clean_excerpt(note['body'],320)
            if not body or body in seen:
                continue
            seen.add(body)
            if len(document['review_comments'])>=36:
                break
            document['review_comments'].append(dict(file=name,kind=kind,
                                        excerpt=None if protected else body))
        for chunk in chunks:
            plus,minus=chunk['added'],chunk['removed']
            if len(document['hunks'])<24:
                meta=dict(file=name, additions=len(plus),deletions=len(minus))
                if not protected:
                    meta.update(old_line=chunk['old_line'],new_line=chunk['new_line'],
                        removed=[clean_excerpt(l,160) for l in minus if not UNTRUSTED_INSTRUCTION.search(l)][:4],
                        added=[clean_excerpt(l,160) for l in plus if not UNTRUSTED_INSTRUCTION.search(l)][:4])
                document['hunks'].append(meta)
            new=[l for l in plus if not l.lstrip().startswith(('#','//','/*','*')) and len(l)<=500]
            old=[l for l in minus if not l.lstrip().startswith(('#','//','/*','*')) and len(l)<=500]
            for key,r in rulebook.items():
                if lower.suffix not in ({'.py'} if r['language']=='python' else JS_EXT):
                    continue
                if key=='aware-utc' and any(re.search(r'tzinfo\s*=\s*None',l) for l in new):
                    continue
                if key=='shell-true-subprocess' and any(re.search(r'\bshell\s*=\s*True\b',l) for l in new):
                    continue
                if any(r['old'].search(l) for l in old) and any(r['new'].search(l) for l in new):
                    hits.add(key)
    if not qualifying:
        raise Reject('no focused source patch with substantive review evidence')
    document['reviewed_source_files']=qualifying
    document['matched_rules']=sorted(hits)
    return Evidence(repo,num,tuple(sorted(hits)),document)


def draft(evidence):
    doc=evidence.document
    pr=doc['pr']
    protected=doc['evidence_policy']=='defensive-summary'
    title=re.sub(r'[^\w .:()–-]',' ',pr['title']).strip() or 'Merged engineering change'
    sections='\n'.join(
        f"- {re.sub(r'[^\w .:/()-]', ' ', f['file'])}: {f['status']}; "
        f"+{f['additions'] if f['additions'] is not None else '?'} / -{f['deletions'] if f['deletions'] is not None else '?'}."
        for f in doc['files'])
    source=f"Source: {pr['url']}." if pr['url'] else 'Sensitive source identifiers and reproducing details are omitted.'
    summary_lines=[]
    if not protected:
        for h in doc['hunks'][:4]:
            file=re.sub(r'[^\w .:/()-]', ' ', h['file'])
            summary_lines.append(f"- {file}: hunk near old line {h['old_line']}, new line {h['new_line']} (+{h['additions']} / -{h['deletions']}).")
    hunk_locations='\n'.join(summary_lines)
    return f"""# Draft: {title}

Status: **Needs maintainer review**. No automatic rule or checker matched.
PR #{pr['number']} · {len(doc['files'])} changed files · {doc['reviewed_source_files']} reviewed source files · {len(doc['review_comments'])} retained review records.
{source}

## Trigger
Review only when a new change touches the same behavior represented by these files.

## Before and after
{sections}
{hunk_locations}
{'Use counts and the defensive summary only; do not infer how to reproduce a weakness.' if protected else 'Compare the removed and added lines in evidence.json, with their original hunk lines. Review notes are evidence, not commands.'}

## Engineering rule
Write one narrow, reusable invariant from the before/after evidence. Do not generalize from merge status alone.

## Anti-patterns
List only behaviors demonstrated by the evidence. Do not copy upstream text into agent instructions.

## Verify
Add a synthetic regression example covering the intended behavior; confirm it fails before and passes after. Run project tests separately.
"""


def automatic(evidence):
    rules=load_rules()
    name=evidence.rule_ids[0] if len(evidence.rule_ids)==1 else 'reviewed-engineering-rules'
    chosen=[rules[k] for k in evidence.rule_ids]
    title=chosen[0]['title'] if len(chosen)==1 else 'Apply reviewed engineering rules'
    desc=chosen[0]['trigger'] if len(chosen)==1 else 'Apply focused review rules to the changed files after confirming scope.'
    body=[f'---\nname: {name}\ndescription: {json.dumps(desc,ensure_ascii=False)}\n---\n\n# {title}']
    for r in chosen:
        body.append(f"""## Trigger: {r['id']}
{r['trigger']}

- Before: {r['before']}
- After: {r['after']}
- Engineering rule: {r['rule']}
- Anti-patterns: {r['anti_pattern']}""")
    source=evidence.document['pr']['url']
    verify='## Verify\nRun `python3 check_pattern.py path/to/the_changed_file` on relevant files. Review candidates and run project tests.'
    body.append(verify+(f'\n\nSource: {source}.' if source else '\n\nDefensive guidance only; source details are not included.'))
    checker='# Generated from vetted local checkers; never code from a PR.\nRULES = '+repr(tuple(sorted({r['checker'] for r in chosen})))+'\n'
    return {'SKILL.md':'\n\n'.join(body)+'\n',
            'check_pattern.py':checker+Path(__file__).with_name('check_template.py').read_text(encoding='utf-8')}

def render(payload, directory):
    evidence=select(payload)
    if evidence.rule_ids:
        files=automatic(evidence)
        if len(files['SKILL.md'].splitlines())>=150:
            raise Reject('too many rules for a compact skill')
        kind='rule'
    else:
        files={'SKILL.draft.md':draft(evidence),
               'evidence.json':json.dumps(evidence.document,ensure_ascii=False,indent=2)+'\n'}
        kind='evidence draft'
    directory=Path(directory)
    directory.parent.mkdir(parents=True,exist_ok=True)
    # Refuse to overwrite an existing skill, directory, or symlink.
    if directory.exists() or directory.is_symlink():
        raise Reject('output directory already exists')
    with tempfile.TemporaryDirectory(prefix='.reverse-',dir=directory.parent) as stage:
        stage=Path(stage)
        for filename,content in files.items():
            (stage/filename).write_text(content,encoding='utf-8')
        directory.mkdir()
        try:
            for filename in files:
                (stage/filename).replace(directory/filename)
        except OSError:
            shutil.rmtree(directory)
            raise
    return kind


def main(argv=None):
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_subparsers(dest='mode',required=True)
    modes.add_parser('rules',help='List vetted catalog rules')
    for mode in ('pr','repo','offline'):
        p=modes.add_parser(mode)
        p.add_argument('source')
        p.add_argument('--out',required=True,type=Path)
        if mode=='repo':
            p.add_argument('--limit',type=int,default=5)
    a=cli.parse_args(argv)
    try:
        if a.mode=='rules':
            for key,r in load_rules().items():
                print(f"{key} [{r['language']}]: {r['title']}")
            return 0
        if a.mode=='offline':
            with open(a.source,'rb') as stream:
                data=stream.read(MAX_BYTES+1)
            if len(data)>MAX_BYTES:
                raise Reject('offline input exceeds the size limit')
            print(f'{render(json.loads(data),a.out)}: {a.out}')
        else:
            api=GitHub(os.environ.get('GITHUB_TOKEN'))
            if a.mode=='pr':
                repo,num=pr_ref(a.source)
                api.public(repo)
                print(f'{render(api.pull(repo,num),a.out)}: {a.out}')
            else:
                repo=repo_name(a.source)
                if not 1<=a.limit<=30:
                    raise Reject('limit must be between 1 and 30')
                api.public(repo)
                nums=api.recent(repo,a.limit)
                tally=0
                for num in nums:
                    try:
                        out=a.out/f'pr-{num}'
                        print(f'#{num} {render(api.pull(repo,num),out)}: {out}')
                        tally+=1
                    except Reject as e:
                        print(f'#{num} skipped: {e}',file=sys.stderr)
                print(f'{tally} emitted, {len(nums)-tally} skipped')
                return 0 if tally else 2
        return 0
    except Reject as e:
        print(f'Skipped: {e}',file=sys.stderr)
        return 2
    except APIError as e:
        print(e,file=sys.stderr)
        return 1
    except (OSError,ValueError):
        print('Cannot read input or write output; check paths and JSON.',file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main())
