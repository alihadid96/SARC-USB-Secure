namespace SARC.USB.Security.Core.Readiness;

/// <summary>
/// Facts collected locally by the Windows platform probe. <c>null</c> = could not be determined.
/// These facts drive the user-facing readiness screen only. The server never relies on them:
/// it makes its own decision from the certificate, attestation and AD (section 6).
/// </summary>
public sealed record PlatformFacts
{
    public bool? DomainJoined { get; init; }
    public string? DomainName { get; init; }
    public bool? TpmPresent { get; init; }

    /// <summary>1 = TPM 1.2, 2 = TPM 2.0.</summary>
    public int? TpmMajorVersion { get; init; }

    public bool? PlatformCryptoProviderAvailable { get; init; }
    public bool? SecureBootEnabled { get; init; }
    public int? OsBuild { get; init; }
    public string? OsEdition { get; init; }

    /// <summary>True on Windows Server. Server and client share build numbers (e.g. 26100), so the build alone is not enough.</summary>
    public bool? IsServerOs { get; init; }
    public bool? MachineAuthCertificatePresent { get; init; }
    public DateTimeOffset? MachineAuthCertificateNotAfterUtc { get; init; }
    public bool? KeyReleaseCertificatePresent { get; init; }

    /// <summary>"All Removable Storage classes: Deny all access" applied through User Configuration (any loaded user profile).</summary>
    public bool? RemovableStorageDeniedForUsers { get; init; }

    /// <summary>The same policy applied through Computer Configuration.</summary>
    public bool? RemovableStorageDeniedForComputer { get; init; }
}

public enum CheckStatus
{
    Pass = 0,
    Warning,
    Fail,
    Unknown,
}

public enum ReadinessVerdict
{
    /// <summary>All local prerequisites for STRICT are present. The server still decides.</summary>
    Ready = 0,

    /// <summary>Something IT can fix (enable TPM in firmware, enrol certificate, …).</summary>
    NeedsAction,
}

public sealed record ReadinessCheck(string Id, CheckStatus Status, string MessageEn, string MessageAr, string? FixEn = null, string? FixAr = null);

public sealed record ReadinessReport(IReadOnlyList<ReadinessCheck> Checks, ReadinessVerdict Verdict);

/// <summary>Configurable OS thresholds (server-provided in production, so they can follow patch policy).</summary>
public sealed record ReadinessOptions
{
    /// <summary>Lowest Windows 11 build accepted without warning (23H2 = 22631).</summary>
    public int MinimumWindows11Build { get; init; } = 22631;

    /// <summary>Windows 10 builds accepted only with a warning that ESU or LTSC must be confirmed (section 31).</summary>
    public IReadOnlySet<int> Windows10BuildsNeedingEsuOrLtsc { get; init; } = new HashSet<int> { 17763, 19044, 19045 };

    /// <summary>Warn when the machine certificate expires within this window.</summary>
    public TimeSpan CertificateExpiryWarning { get; init; } = TimeSpan.FromDays(30);
}

/// <summary>
/// Built-in readiness check (ADR-0006): replaces a separate discovery step. Runs inside the service at
/// start-up and on demand from the client, and explains each problem in Arabic and English.
/// </summary>
public static class ReadinessEvaluator
{
    public static ReadinessReport Evaluate(PlatformFacts facts, ReadinessOptions options, DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(options);
        var checks = new List<ReadinessCheck>
        {
            Domain(facts),
            Os(facts, options),
            Tpm(facts),
            Pcp(facts),
            SecureBoot(facts),
            Certificate(facts, options, nowUtc),
            KeyRelease(facts),
            UsbPolicy(facts),
        };
        var verdict = checks.Any(c => c.Status is CheckStatus.Fail or CheckStatus.Unknown) ? ReadinessVerdict.NeedsAction : ReadinessVerdict.Ready;
        return new ReadinessReport(checks, verdict);
    }

    private static ReadinessCheck Domain(PlatformFacts f) => f.DomainJoined switch
    {
        true => new("domain", CheckStatus.Pass, $"Joined to domain {f.DomainName}.", $"الجهاز منضم إلى الدومين {f.DomainName}."),
        false => new("domain", CheckStatus.Fail, "This computer is not joined to the organization's domain.", "هذا الجهاز غير منضم إلى دومين المنظمة.",
            "Only SARC domain computers can be used.", "يمكن استخدام أجهزة دومين الهلال الأحمر فقط."),
        null => Unknown("domain"),
    };

    private static ReadinessCheck Os(PlatformFacts f, ReadinessOptions o)
    {
        if (f.OsBuild is not { } build) { return Unknown("os"); }
        if (f.IsServerOs == true)
        {
            return new("os", CheckStatus.Warning, $"Windows Server (build {build}): not a standard employee workstation; allowed only for IT or recovery use.",
                $"ويندوز سيرفر (الإصدار {build}): ليس جهاز موظف عادي؛ مسموح فقط لاستخدام قسم المعلوماتية أو الاسترداد.");
        }
        if (build >= 22000)
        {
            return build >= o.MinimumWindows11Build
                ? new("os", CheckStatus.Pass, $"Windows 11 build {build}.", $"ويندوز 11، الإصدار {build}.")
                : new("os", CheckStatus.Fail, $"Windows 11 build {build} is no longer supported.", $"إصدار ويندوز 11 ({build}) لم يعد مدعوماً.",
                    "Install the latest Windows 11 feature update.", "ثبّت آخر تحديث ميزات لويندوز 11.");
        }
        return o.Windows10BuildsNeedingEsuOrLtsc.Contains(build)
            ? new("os", CheckStatus.Warning, $"Windows 10 build {build}: allowed only with ESU or an LTSC edition.", $"ويندوز 10 ({build}): مسموح فقط مع ESU أو نسخة LTSC.",
                "Plan the upgrade to Windows 11.", "خطط للترقية إلى ويندوز 11.")
            : new("os", CheckStatus.Fail, $"Windows build {build} is not supported.", $"إصدار ويندوز ({build}) غير مدعوم.",
                "Upgrade to a supported Windows version.", "رقِّ إلى إصدار ويندوز مدعوم.");
    }

    private static ReadinessCheck Tpm(PlatformFacts f)
    {
        if (f.TpmPresent is null) { return Unknown("tpm"); }
        if (f.TpmPresent == false)
        {
            return new("tpm", CheckStatus.Fail, "No TPM was found.", "لم يتم العثور على شريحة TPM.",
                "Enable Intel PTT / AMD fTPM in the BIOS/UEFI settings.", "فعّل Intel PTT أو AMD fTPM من إعدادات BIOS/UEFI.");
        }
        return f.TpmMajorVersion == 2
            ? new("tpm", CheckStatus.Pass, "TPM 2.0 is present.", "شريحة TPM 2.0 موجودة.")
            : new("tpm", CheckStatus.Fail, "The TPM is not version 2.0.", "إصدار شريحة TPM ليس 2.0.",
                "Switch the firmware TPM to 2.0 mode in the BIOS, if supported.", "حوّل TPM إلى الإصدار 2.0 من BIOS إن كان مدعوماً.");
    }

    private static ReadinessCheck Pcp(PlatformFacts f) => f.PlatformCryptoProviderAvailable switch
    {
        true => new("pcp", CheckStatus.Pass, "Windows can store keys in the TPM.", "يستطيع ويندوز حفظ المفاتيح داخل شريحة TPM."),
        false => new("pcp", CheckStatus.Fail, "Windows cannot use the TPM for keys.", "لا يستطيع ويندوز استخدام TPM لحفظ المفاتيح.",
            "Check that the TPM is enabled and ready (tpm.msc).", "تأكد أن TPM مفعّلة وجاهزة (tpm.msc)."),
        null => Unknown("pcp"),
    };

    private static ReadinessCheck SecureBoot(PlatformFacts f) => f.SecureBootEnabled switch
    {
        true => new("secureboot", CheckStatus.Pass, "Secure Boot is on.", "الإقلاع الآمن (Secure Boot) مفعّل."),
        false => new("secureboot", CheckStatus.Fail, "Secure Boot is off.", "الإقلاع الآمن (Secure Boot) غير مفعّل.",
            "Enable Secure Boot in the UEFI settings.", "فعّل Secure Boot من إعدادات UEFI."),
        // Legacy BIOS or no access: not verifiable, not a failure (section 24: only where reliable).
        null => new("secureboot", CheckStatus.Warning, "Secure Boot state could not be read.", "تعذّرت قراءة حالة الإقلاع الآمن."),
    };

    private static ReadinessCheck Certificate(PlatformFacts f, ReadinessOptions o, DateTimeOffset now)
    {
        if (f.MachineAuthCertificatePresent is null) { return Unknown("cert"); }
        if (f.MachineAuthCertificatePresent == false || f.MachineAuthCertificateNotAfterUtc is not { } notAfter)
        {
            return new("cert", CheckStatus.Fail, "This computer has no SARC USB machine certificate.", "لا يملك هذا الجهاز شهادة جهاز خاصة بـ SARC USB.",
                "Ask IT to add the computer to the authorized group; the certificate is issued automatically.", "اطلب من قسم المعلوماتية إضافة الجهاز إلى المجموعة المصرّح لها؛ تصدر الشهادة تلقائياً.");
        }
        if (notAfter <= now)
        {
            return new("cert", CheckStatus.Fail, "The machine certificate has expired.", "انتهت صلاحية شهادة الجهاز.",
                "Ask IT to renew it (gpupdate /force, then restart).", "اطلب من قسم المعلوماتية تجديدها (gpupdate /force ثم أعد التشغيل).");
        }
        return notAfter - now <= o.CertificateExpiryWarning
            ? new("cert", CheckStatus.Warning, $"The machine certificate expires on {notAfter:yyyy-MM-dd}.", $"تنتهي صلاحية شهادة الجهاز في {notAfter:yyyy-MM-dd}.")
            : new("cert", CheckStatus.Pass, "Machine certificate is valid.", "شهادة الجهاز صالحة.");
    }

    private static ReadinessCheck KeyRelease(PlatformFacts f) => f.KeyReleaseCertificatePresent switch
    {
        true => new("keyrelease", CheckStatus.Pass, "Key-release certificate is present.", "شهادة استلام المفاتيح موجودة."),
        false => new("keyrelease", CheckStatus.Fail, "Key-release certificate is missing.", "شهادة استلام المفاتيح غير موجودة.",
            "Ask IT to check certificate auto-enrolment.", "اطلب من قسم المعلوماتية فحص التسجيل التلقائي للشهادات."),
        null => Unknown("keyrelease"),
    };

    private static ReadinessCheck UsbPolicy(PlatformFacts f)
    {
        if (f.RemovableStorageDeniedForUsers == true)
        {
            return new("usbpolicy", CheckStatus.Pass, "Windows blocks ordinary USB storage for users.", "ويندوز يمنع الفلاشات العادية عن المستخدمين.");
        }
        if (f.RemovableStorageDeniedForComputer == true)
        {
            return new("usbpolicy", CheckStatus.Warning,
                "USB storage is blocked by Computer Configuration. Confirm it does not also block the SARC service.",
                "منع الفلاشات مطبّق من إعدادات الكمبيوتر. تأكد أنه لا يمنع خدمة SARC أيضاً.",
                "Prefer User Configuration (see docs/GroupPolicy-USB.ar.md).", "الأفضل تطبيقه من إعدادات المستخدم (راجع docs/GroupPolicy-USB.ar.md).");
        }
        if (f.RemovableStorageDeniedForUsers == false && f.RemovableStorageDeniedForComputer == false)
        {
            return new("usbpolicy", CheckStatus.Fail,
                "Windows does not block ordinary USB storage. Only the SARC service is blocking it.",
                "ويندوز لا يمنع الفلاشات العادية. خدمة SARC وحدها تمنعها حالياً.",
                "Ask IT to apply the SARC-USB Group Policy (All Removable Storage classes: Deny all access, User Configuration).",
                "اطلب من قسم المعلوماتية تطبيق سياسة SARC-USB (All Removable Storage classes: Deny all access من إعدادات المستخدم).");
        }
        return new("usbpolicy", CheckStatus.Warning, "The USB blocking policy could not be checked (no user signed in).", "تعذّر التحقق من سياسة منع الفلاشات (لا يوجد مستخدم مسجّل دخول).");
    }

    private static ReadinessCheck Unknown(string id) =>
        new(id, CheckStatus.Unknown, "This check could not be completed.", "تعذّر إكمال هذا الفحص.",
            "Restart the SARC USB Secure service, then contact IT.", "أعد تشغيل خدمة SARC USB Secure ثم تواصل مع قسم المعلوماتية.");
}
