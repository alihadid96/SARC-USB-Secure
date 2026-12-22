namespace SARC.USB.Client;

/// <summary>Arabic and English interface text (section 16). Arabic is the default.</summary>
internal static class Strings
{
    private static readonly Dictionary<string, (string Ar, string En)> Table = new()
    {
        ["Org"] = ("الهلال الأحمر العربي السوري", "Syrian Arab Red Crescent"),
        ["LanguageButton"] = ("English", "العربية"),
        ["ServiceConnected"] = ("متصل بخدمة SARC USB Secure.", "Connected to the SARC USB Secure service."),
        ["ServiceMissing"] = ("خدمة SARC USB Secure غير مثبتة أو متوقفة. تُعرض نتائج فحص محلية فقط.",
                              "The SARC USB Secure service is not installed or not running. Showing a local check only."),
        ["ServerNotConfigured"] = (" الخادم المركزي غير مُعدّ بعد، لذلك لا يمكن فتح أي فلاشة مشفّرة.",
                                   " The central server is not configured yet, so no encrypted drive can be opened."),
        ["Devices"] = ("الفلاشات المتصلة", "Connected USB drives"),
        ["Refresh"] = ("تحديث", "Refresh"),
        ["NoDevices"] = ("لا توجد فلاشة متصلة.", "No USB drive connected."),
        ["StatusEncrypted"] = ("مشفّرة (SARC)", "Encrypted (SARC)"),
        ["StatusPlain"] = ("غير مشفّرة", "Not encrypted"),
        ["StatusDamaged"] = ("تالفة أو معدّلة", "Damaged or tampered"),
        ["Encrypt"] = ("تشفير", "Encrypt"),
        ["Unlock"] = ("فتح", "Unlock"),
        ["Lock"] = ("قفل", "Lock"),
        ["Eject"] = ("إخراج آمن", "Safe eject"),
        ["NotYet"] = ("غير متاح بعد: يتطلب الخادم المركزي (قيد التطوير).", "Not available yet: requires the central server (in development)."),
        ["Computer"] = ("فحص هذا الجهاز", "This computer"),
        ["Ready"] = ("الجهاز جاهز. القرار النهائي للخادم المركزي.", "Ready. The central server makes the final decision."),
        ["NeedsAction"] = ("يحتاج هذا الجهاز إلى إجراء من قسم المعلوماتية.", "This computer needs action by IT."),
        ["Checking"] = ("جارٍ الفحص…", "Checking…"),
        ["Id"] = ("المعرّف", "ID"),
        ["Size"] = ("السعة", "Size"),
        ["Fix"] = ("الحل:", "Fix:"),
        ["Version"] = ("الإصدار", "Version"),
        ["StatusBlocked"] = ("محظورة", "Blocked"),
        ["BlockedBanner"] = ("تم حظر فلاشة غير مصرّح بها. يُسمح فقط بفلاشات SARC المشفّرة.",
                             "An unauthorized USB drive was blocked. Only SARC encrypted drives are allowed."),
        ["AuditMode"] = (" (وضع التجربة: الفلاشات غير المصرّح بها تُسجَّل ولا تُحظر.)", " (Pilot mode: unauthorized drives are logged, not blocked.)"),
    };

    public static string Get(string key, bool arabic) =>
        Table.TryGetValue(key, out var v) ? (arabic ? v.Ar : v.En) : key;
}
