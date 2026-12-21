# reverse-skill-compiler — مُترجم مهارات الوكلاء العكسي

[English](README.md) · [SKILL.md](SKILL.md)

أداة بايثون بدون مكتبات خارجية تحوّل طلبات الدمج (GitHub PRs) الصغيرة والمراجعة إلى مهارة (`SKILL.md`) قابلة لإعادة الاستخدام مع فاحص محلي (`check_pattern.py`)، مع دعم كامل للوضع المحلي (Offline).

## البدء السريع

```sh
python3 -m reverse_skill_compiler rules
python3 -m reverse_skill_compiler pr 'OWNER/REPO#123' --out generated/one
python3 -m reverse_skill_compiler repo OWNER/REPO --limit 3 --out generated
python3 -m reverse_skill_compiler offline input.json --out generated/local
python3 -m unittest -v
```

## الميزات الأساسية

- **كتالوج قواعد موثوق (`rules.json`):** يضم 16 قاعدة لـ Python وJavaScript/TypeScript (بما فيها التوقيت الآمن، استثناءات بايثون، SQL، `pickle`، `open(..., encoding="utf-8")`، `innerHTML`، `dangerouslySetInnerHTML`، و`new Function`).
- **فحص ملفات ومجلدات محلياً:** الفاحص المولّد `check_pattern.py` يفحص ملفات فردية أو مجلدات كاملة بشكل متكرر بدون تنفيذ الكود المفحوص.
- **حماية الأدلة والخصوصية:** يرفض أي بيانات اعتماد محتملة، يتجاهل تعليقات البوتات أو محاولات حقن التعليمات، ويستخدم المراجعات الرسمية (`review_summaries`) تلقائياً عند عدم وجود تعليقات inline مؤهلة.
- **لا يكتب فوق مجلد موجود:** يحفظ الناتج بشكل ذرّي في مجلد جديد فقط.
