# DevSecOps SIEM Lab

**الغرض:** مختبر DevSecOps و SIEM متكامل — حاوية Docker مقوّاة (non-root)، مسح أمني (Trivy + gitleaks)، قواعد كشف Wazuh، وأساسيات أمان Kubernetes (RBAC، NetworkPolicy، Secrets).
**التكلفة:** 0$ — أدوات مفتوحة المصدر فقط، لا يتطلب حساب سحابي.
**بيانات:** صناعية فقط — لا بيانات شخصية حقيقية، لا أسرار حقيقية، عناوين IP اصطناعية.

## هيكل المشروع

```
devsecops-siem-lab/
├── Dockerfile                    # حاوية مقوّاة، مستخدم غير جذر (non-root)
├── .dockerignore                 # استبعاد الملفات الحساسة من الصورة
├── requirements.txt              # تبعيات بايثون (فارغة لأغراض التوضيح)
├── .env.example                  # متغيرات بيئة (بدون أسرار)
├── .github/workflows/ci.yml      # GitHub Actions: Trivy + gitleaks (contents: read)
├── wazuh/rules/local_rules.xml   # قواعد كشف Wazuh (اصطناعية)
├── kubernetes/
│   ├── rbac/
│   │   ├── serviceaccount.yaml   # حساب خدمة بدون توكن تلقائي
│   │   ├── role.yaml             # دور بصلاحيات قراءة فقط (Least Privilege)
│   │   └── rolebinding.yaml      # ربط الدور بالحساب
│   ├── networkpolicy/
│   │   └── deny-all-ingress.xml  # رفض كل حركة دخول افتراضياً (Zero Trust)
│   └── secrets/
│       └── secret-example.yaml   # مثال على秘密 (قيم وهمية فقط)
└── README.md                     # هذا الملف
```

## الحاوية المقوّاة (Dockerfile)

- **مستخدم غير جذر (non-root):** ينشئ مستخدم `appuser` وينفذ الحاوية به.
- **لا祺ات غير ضرورية:** يثبّت فقط `ca-certificates`, `curl`, `gnupg` وينظف ذاكرة التخزين المؤقت.
- **فحص صحة (HEALTHCHECK):** يتحقق من حالة الحاوية دورياً.
- ** تسميات أمان:** تحدد أن الحاوية خضعت لفحص الأمان وتعمل كمستخدم غير جذر.

بناء الصورة:
```bash
docker build -t devsecops-siem-lab .
```

تشغيل الحاوية كمستخدم غير جذر:
```bash
docker run --rm -u appuser devsecops-siem-lab
```

## مسح الأمان في GitHub Actions

ملف `.github/workflows/ci.yml` يشمل وظيفتين:

| الوظيفة | الأداة | الصلاحيات | الغرض |
|--------|-------|-----------|------|
| `trivy-image-scan` | Trivy | `contents: read` | مسح ثغرات في صورة Docker الأساسية (`python:3.11-slim`) |
| `gitleaks-secret-scan` | Gitleaks | `contents: read` | كشف الأسرار المسربة في سجل Git الكامل (full commit SHA) |

ملاحظات:
- `fetch-depth: 0` يجلب التاريخ الكامل لـ Git لتمكين gitleaks من الفحص عبر جميع الالتزامات.
- `contents: read` هي أدنى صلاحية مطلوبة للقراءة فقط.
- Trivy و gitleaks **NOT RUN** في هذه البيئة المحلية (الأدوات غير مثبتة). ستُنفذ في GitHub Actions عند الدفع إلى المستودع.

## قواعد كشف Wazuh

ملف `wazuh/rules/local_rules.xml` يشمل قواعد اصطناعية لكشف:

| المعرف | المستوى | الغرض |
|--------|--------|------|
| 100001 | 7 | فشل متكرر في مصادقة SSH (احتمال محاولة اختراق بالقوة الغاشمة) |
| 100002 | 10 | محاولة تسجيل دخول لجذر عبر SSH (يجب تعطيله) |
| 100003 | 5 | تشغيل حاوية Docker — التحقق من مصدر الصورة |
| 100004 | 8 | حاوية Docker تعمل بنظام من privilegi (خطر أمني) |
| 100005 | 7 | Pod في Kubernetes يعمل كمستخدم جذر (يجب أن يكون non-root) |
| 100006 | 6 | نطاق اسم في Kubernetes بدون NetworkPolicy |
| 100007 | 9 | سر (Secret) في Kubernetes مكشوف كمتغير بيئة نصي |

## أساسيات أمان Kubernetes

### RBAC (التحكم بالوصول بناءً على الأدوار)
- `ServiceAccount` دون تحميل توكن تلقائي (`automountServiceAccountToken: false`).
- `Role` بصلاحيات قراءة فقط (`get`, `list`, `watch`) على `configmaps` و `secrets`.
- لا توجد صلاحيات كتابة أو حذف أو تعديل — قراءة فقط بالتصميم.

### NetworkPolicy
- `deny-all-ingress`: يرفض كل حركة دخول افتراضياً (نموذج Zero Trust).
- يُسمح بحركة محددة فقط عبر قواعد NetworkPolicy إضافية.

### Secrets
- مثال على `Secret` بقيم وهمية (`REPLACE-WITH-EXTERNAL-SECRET-MANAGER`).
- في الإنتاج، يُنصح باستخدام External Secrets أو HashiCorp Vault بدلاً من تخزين الأسرار مباشرة في YAML.

## ملاحظات مهمة

- لا توجد أسرار حقيقية في الكود. جميع القيم في `.env.example` وملفات YAML هي بدائل صناعية.
- هذا المختبر للتدريب والتعليم فقط، ولا يُنشر على بيئة إنتاج حقيقية.
- Trivy و gitleaks **NOT RUN** محلياً (غير مثبتتين). ستُنفذ في GitHub Actions.