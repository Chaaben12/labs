# AWS Auto Remediation Lab — IAC + Python/boto3

**الغرض:** مختبر توحيد البنية التحتية (IaC) والتحكيم التلقائي للأمان على AWS باستخدام Terraform وPython/boto3.
**التكلفة:** 0$ عند الاختبار المحلي على LocalStack. لا يتطلب حساب AWS حقيقي للاختبار.
**بيانات:** صناعية فقط — لا بيانات شخصية حقيقية، لا مفاتيح AWS حقيقية.

## هيكل المشروع

```
aws-auto-remediation-iac/
├── terraform/
│   ├── main.tf              # provider + modules
│   ├── variables.tf         # متغيرات بما في ذلك use_localstack
│   ├── iam.tf               # دور IAM بصلاحية أقل (Least Privilege)
│   ├── security-groups.tf   # مجموعات أمان بدون 0.0.0.0/0
│   └── outputs.tf           # مخرجاتterraform
├── python/
│   ├── remediation.py       # سكريبت كشف وإغلاق قواعد 0.0.0.0/0 (boto3)
│   ├── requirements.txt     # تبعيات بايثون
│   └── tests/
│       ├── __init__.py
│       └── test_remediation.py  # اختبارات moto + pytest (غير متصلة)
├── docker-compose.yml       # LocalStack محلي (127.0.0.1:4566)
├── .github/workflows/ci.yml # GitHub Actions: terraform validate + Trivy + Checkov
├── .env.example             # متغيرات بيئة (بدون أسرار)
└── README.md                # هذا الملف
```

## كيف يعمل (بتكلفة 0$)

### الوضع الافتراضي: LocalStack (مجاني، محلي)
المختبر مُضبط افتراضياً على `use_localstack = true`، مما يعني:
- لا يتم إنشاء أي موارد AWS حقيقية.
- لا تُفرض أي تكاليف.
- يستخدم LocalStack عبر Docker لمحاكاة خدمات AWS محلياً على `127.0.0.1:4566`.

### الوضع الحقيقي: AWS حقيقي
يمكن التبديل إلى AWS حقيقي عن طريق:
```bash
export USE_LOCALSTACK=false
export USE_LOCALSTACK=false
```
> **تحذير:** وضع AWS حقيقي قد يفرض تكاليف بناءً على استخدامك. يُطلب إذنك الصريح قبل تشغيل أي موارد AWS حقيقية.

## خطوات التشغيل (المحلي — $0)

### 1. تشغيل LocalStack عبر Docker
```bash
docker-compose up -d
```
يبدأ LocalStack على `http://127.0.0.1:4566`.

### 2. تعيين متغيرات البيئة
```bash
export USE_LOCALSTACK=true
export DRY_RUN=true
export AWS_REGION=us-east-1
export LOCALSTACK_ENDPOINT=http://127.0.0.1:4566
```

### 3. تشغيل اختبارات بايثون (moto — غير متصلة تماماً)
```bash
cd python
pip install -r requirements.txt
pytest tests/ -v
```
هذه الاختبارات تستخدم `moto لمحاكاة AWS محلياً دون اتصال بالإنترنت.

### 4. تشغيل السكريبت العلاجي (Dry-Run افتراضياً)
```bash
python remediation.py
```
بالافتراض (`DRY_RUN=true`)، السكريكت يكتشف فقط القواعد المفتوحة (`0.0.0.0/0`) ولا يجري أي تغييرات. لتطبيق التغييرات فعلياً:
```bash
export DRY_RUN=false
python remediation.py
```

### 5. التحقق من صحةterraform
```bash
cd terraform
terraform init
terraform validate
```
> `terraform validate` **NOT RUN** في هذه البيئة (Terraform غير مثبت محلياً). سيُنفذ في GitHub Actions.

### 6. إتلاف الموارد عند الانتهاء (terraform destroy)
```bash
cd terraform
terraform destroy
```
> **تذكير هام:** بعد الانتهاء من الاختبار، نفذ `terraform destroy` لإتلاف أي موارد تم إنشاؤها لتجنب تكاليف غير ضرورية (في حالة استخدام AWS حقيقي).

## مسح الأمان في GitHub Actions

ملف `.github/workflows/ci.yml` يشمل:

| الوظيفة | الأداة | الغرض |
|--------|-------|------|
| `terraform-validate` | Terraform | التحقق من صحة كودterraform |
| `python-tests` | pytest + moto | تشغيل اختبارات البايثون دون AWS حقيقي |
| `trivy-scan` | Trivy | فحص الثغرات الأمنية في نظام الملفات |
| `checkov-scan` | Checkov | فحص كودterraform بحثاً عن مشكلات أمان IaC |

> Trivy و Checkov **NOT RUN** في هذه البيئة (غير مثبتتين محلياً). ستُنفذ في GitHub Actions عند الدفع إلى المستودع.

## ملاحظات مهمة

- **لا توجد أسرار في الكود:** جميع المفاتيح في `.env.example` هي بدائل صناعية فقط.
- **IAM بأقل صلاحيات:** دور IAM مصمم بحيث يسمح فقط بـ `DescribeSecurityGroups` و `RevokeSecurityGroupIngress` على الموارد الوسومة بـ `AutoRemediationLab=true`.
- **لا يوجد 0.0.0.0/0:** مجموعات الأمان فيterraform لا تسمح بأي مدخل من `0.0.0.0/0`. السكريبت بايبيثون يكشف عن أي قاعدة مفتوحة كهذه ويقوم بإغلاقها.
- **الاختبار المحلي فقط:** هذا المختبر تم اختباره محلياً على LocalStack. لم يتم نشره على AWS حقيقي.