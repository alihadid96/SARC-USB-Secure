# SARC USB Secure — تجربة النسخة 0.4 على جهاز ويندوز

**هذه نسخة تجريبية.** ما بتشفّر ولا بتفتح أي فلاشة بعد، لأن الخادم المركزي لسا قيد التطوير.
بتعرض الفلاشات المتصلة، وبتعرّف إذا الفلاشة مشفّرة بـ SARC، وبتفحص الجهاز: الدومين، وTPM، والإقلاع الآمن، والويندوز، والشهادات.

ما بتحتاج تثبيت .NET ولا أي برنامج تاني.

## 1. التشغيل المباشر (بدون تثبيت)

1. فك ضغط الملف بأي مجلد.
2. شغّل `SarcUsbSecure.exe`.
3. إذا طلعت رسالة SmartScreen ("Windows protected your PC")، اضغط **More info** ثم **Run anyway**.
   هالرسالة بتطلع لأن البرنامج لسا ما انوقّع رقمياً. التوقيع رح يصير بشهادة من AD CS تبعكم (ADR-0005).

رح تشوف شريط بيقول إن الخدمة غير مثبتة. هاد طبيعي، والفحص بيشتغل محلياً.

## 2. تثبيت الخدمة (اختياري، بدها صلاحية مسؤول)

افتح PowerShell كمسؤول (Run as administrator):

```powershell
# انسخ البرنامج لمكان ما بيقدر المستخدم العادي يعدّل فيه
New-Item -ItemType Directory -Force "C:\Program Files\SARC USB Secure" | Out-Null
Copy-Item -Recurse -Force .\* "C:\Program Files\SARC USB Secure\"

# سجّل الخدمة وشغّلها
sc.exe create SARCUSBSecure binPath= "\"C:\Program Files\SARC USB Secure\service\SarcUsbService.exe\"" start= auto DisplayName= "SARC USB Secure"
sc.exe description SARCUSBSecure "SARC USB Secure background service"
sc.exe start SARCUSBSecure
```

بعدها شغّل `C:\Program Files\SARC USB Secure\SarcUsbSecure.exe`. الشريط لازم يقول "متصل بخدمة SARC USB Secure".
سجلات الخدمة موجودة بـ Event Viewer ← Windows Logs ← Application.

### إزالة الخدمة

```powershell
sc.exe stop SARCUSBSecure
sc.exe delete SARCUSBSecure
Remove-Item -Recurse -Force "C:\Program Files\SARC USB Secure"
```

## 3. شو المطلوب منك

جرّب على جهاز موظف عادي (Windows 10 أو 11، منضم للدومين)، وابعتلي صورة شاشة لقسم "فحص هذا الجهاز".
هيك منعرف إذا TPM مفعّل عندكم أو بدو تفعيل من البيوس.

**ملاحظة:** فحص الشهادات رح يطلع ✖ لأن قوالب شهادات SARC USB لسا ما انعملت بـ AD CS. هاد متوقع.
