"""Compile evidence from focused merged public GitHub PRs into local skills."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_BYTES = 4_000_000
OWNER = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})'
REPO = r'[A-Za-z0-9_.-]{1,100}'
PAIR = OWNER + '/' + REPO
SENSITIVE = re.compile(r'\b(?:cve[- ]?\d|ghsa[- ]|security|vulnerab\w*|exploit\w*|cryptanaly\w*|cryptograph\w*|cipher\w*|rsa|ecdh|ecdsa|sha[-_]?\d+|aes|ml[-_ ]?kem|auth(?:entication|orization)?|token|credentials?|password|oauth|xss|sqli|ssrf|rce|csrf|sandbox[-_ ]escape)\b', re.I)
NOISE = re.compile(r'^(?:revert\b)|^(?:\[(?:docs|chore)\][ :]*|(?:docs?|chore|style|build)(?:\([^)]*\))?\s*:\s*)|\b(?:typos?|spelling|whitespace.only|formatting.only)\b', re.I)
LOCK_NAMES = {'package-lock.json','yarn.lock','pnpm-lock.yaml','bun.lock','bun.lockb','pipfile.lock','poetry.lock','uv.lock','cargo.lock','composer.lock','gemfile.lock'}
SOURCE_EXT = {'.py','.js','.ts','.jsx','.tsx','.go','.rs','.java','.kt','.cs','.c','.cpp','.h','.rb','.php','.swift','.sh','.lua','.sql'}
RULES = {
    'aware-utc': (r'\b(?:[A-Za-z_]\w*\.)*utcnow\(\s*\)', r'\b(?:[A-Za-z_]\w*\.)*now\(\s*(?:tz\s*=\s*)?(?:[A-Za-z_]\w*\.)?(?:timezone\.utc|UTC)\s*\)',
                  'Use timezone-aware UTC timestamps','Python code generating UTC timestamps for comparison, storage or serialization.',
                  'A UTC timestamp was generated with no timezone attached.','Generate UTC with an explicit timezone, then verify callers expect an aware value.',
                  'Use `datetime.now(timezone.utc)` for new UTC timestamps. Check serialization, existing naive records, and explicit compatibility boundaries.',
                  'Do not use `datetime.utcnow()` in a workflow that expects aware timestamps or strip timezone information to silence type mismatches.'),
    'monotonic-elapsed': (r'\btime\.time\(\s*\)',r'\btime\.monotonic\(\s*\)',
                         'Use a monotonic clock for elapsed time','Python timeout or duration code measuring elapsed time in one process.',
                         'An elapsed-time calculation used the wall clock.','The elapsed-time sampling uses a monotonic clock.',
                         'Use the same monotonic clock at both ends of a duration. Keep wall-clock time for timestamps.',
                         'Do not persist monotonic readings as date/time values, compare across hosts, or mix clock types.'),
}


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
        # Some PRs carry only a formal review body. Use it as context, not as an
        # inline review comment unless it actually contains a substantive note.
        summaries = []
        if not reviews:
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


def includes_sensitive(parts):
    return any(SENSITIVE.search(p.replace('_',' ').replace('/',' ')) for p in parts if isinstance(p,str))


def preflight(info):
    if not isinstance(info,dict) or not isinstance(info.get('merged_at'),str) or not info['merged_at']:
        raise Reject('PR is not merged')
    title = info.get('title')
    labels = info.get('labels') or []
    if not isinstance(title,str) or not isinstance(labels,list):
        raise Reject('invalid PR metadata')
    if includes_sensitive([title, info.get('body')] + [x.get('name') for x in labels if isinstance(x,dict)]):
        raise Reject('security-sensitive input is outside the supported scope')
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
    current = None
    for line in patch.splitlines():
        if line.startswith('@@ '):
            if current is not None:
                yield current
            current = ([], [])
        elif current is not None and line.startswith('+'):
            current[0].append(line[1:])
        elif current is not None and line.startswith('-'):
            current[1].append(line[1:])
    if current is not None:
        yield current


def select(payload):
    if not isinstance(payload,dict):
        raise Reject('input must be a JSON object')
    info = payload.get('pr')
    preflight(info)
    repo = repo_name(payload.get('repo'))
    num = info.get('number')
    if type(num) is not int or not 1 <= num <= 9_999_999_999:
        raise Reject('invalid PR number')
    files = payload.get('files')
    if files is None and isinstance(payload.get('diff'),str):
        files = parse_diff(payload['diff'])
    if not isinstance(files,list) or len(files)!=info['changed_files'] or any(not isinstance(f,dict) or not isinstance(f.get('filename'),str) for f in files):
        raise Reject('changed file data is incomplete or invalid')
    reviews = payload.get('review_comments',[])
    summaries = payload.get('review_summaries',[])
    if not isinstance(reviews,list) or not isinstance(summaries,list):
        raise Reject('invalid review data')
    all_reviews = reviews+summaries
    if len(all_reviews)>=100 or any(not isinstance(x,dict) for x in all_reviews):
        raise Reject('review evidence exceeds limit or is invalid')
    if includes_sensitive([f['filename'] for f in files]+[f.get('previous_filename') for f in files]+[x.get('body') for x in all_reviews]+[f.get('patch') for f in files]):
        raise Reject('security-sensitive input is outside the supported scope')
    candidates = []
    for f in files:
        path = PurePosixPath(f['filename'].lower())
        if path.name in LOCK_NAMES or path.suffix not in SOURCE_EXT or any(p in {'docs','doc','documentation'} for p in path.parts[:-1]):
            continue
        patch = f.get('patch')
        if not isinstance(patch,str) or len(patch)>80_000:
            raise Reject('source patch missing or too large')
        chunks = list(hunks(patch))
        plus = [line for p,_ in chunks for line in p]
        minus = [line for _,m in chunks for line in m]
        if any(k in f and (type(f[k]) is not int or f[k]!=n) for k,n in [('additions',len(plus)),('deletions',len(minus))]):
            raise Reject('source patch is incomplete')
        scoped = [x for x in reviews if x.get('path') == f['filename']]
        evidence = scoped if scoped else ([] if reviews else summaries)
        evidence = [x for x in evidence if isinstance(x.get('body'),str) and len(x['body'].strip())>=12 and len(x['body'])<=10_000]
        if plus and minus and evidence:
            candidates.append((path,chunks))
    if not candidates:
        raise Reject('no focused source replacement with substantive review evidence')
    hits = set()
    for path,chunks in candidates:
        if path.suffix == '.py':
            for name,(old,new,*_) in RULES.items():
                for p,m in chunks:
                    added = [l for l in p if not l.lstrip().startswith('#')]
                    removed = [l for l in m if not l.lstrip().startswith('#')]
                    if name=='aware-utc' and any(re.search(r'tzinfo\s*=\s*None',l) for l in added):
                        continue
                    if any(re.search(old,l) for l in removed) and any(re.search(new,l) for l in added):
                        hits.add(name)
    return repo, num, sorted(hits)


def render(payload, directory):
    repo,num,hits = select(payload)
    if len(hits)==1:
        name=hits[0]
        _,_,title,trigger,before,after,rule,anti = RULES[name]
        validation = 'Run `python3 check_pattern.py path/to/the_changed_file.py`. Review its limits and run project tests.'
        files = {'check_pattern.py': '# Generated from the compiler rule library. Never code from a PR.\nRULE = '+repr(name)+'\n'+Path(__file__).with_name('check_template.py').read_text(encoding='utf-8')}
    else:
        name='review-merged-change'
        title='Review an observed source replacement'
        trigger='An agent is reviewing a related change and has a verified merged PR with review evidence.'
        before='The reviewed patch removes existing source lines.'
        after='The reviewed patch supplies replacement source lines; equivalence has not been independently verified.'
        rule='No reusable rule is inferred automatically. A maintainer should identify the focused invariant and prove it with a failing-before, passing-after test before adopting it.'
        anti='Do not treat merge status or an unrecognized diff as proof that an engineering rule is general or correct.'
        validation='Use the manual checklist. No executable check was issued.'
        files={'CHECKLIST.md':'# Manual verification\n\n- Verify the intended invariant in the reviewed patch.\n- Write a tiny failing-before and passing-after fixture.\n- Confirm the rule applies beyond this one change before adopting it.\n'}
    files['SKILL.md']=f"""---
name: {name}
description: {trigger}
---

# {title}

## Trigger
{trigger}

## Before and after
- Before: {before}
- After: {after}

## Engineering rule
{rule}

## Anti-patterns
{anti}

## Verify
{validation}

Source: https://github.com/{repo}/pull/{num}. Merged PR with review evidence; no source text or executable code copied.
"""
    assert len(files['SKILL.md'].splitlines())<150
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
    return 'rule' if len(hits)==1 else 'manual checklist'


def main(argv=None):
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_subparsers(dest='mode',required=True)
    for mode in ('pr','repo','offline'):
        p=modes.add_parser(mode)
        p.add_argument('source')
        p.add_argument('--out',required=True,type=Path)
        if mode=='repo':
            p.add_argument('--limit',type=int,default=5)
    a=cli.parse_args(argv)
    try:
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
