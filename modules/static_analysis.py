from androguard.core import dex
from androguard.misc import AnalyzeAPK
from androguard.util import set_log

SENSITIVE_PERMISSIONS = {
    "android.permission.READ_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.INTERNET",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}


def run(apk_path) -> dict:
    """
    Extract static features from APK using Androguard

    Args:
        apk_path: Path to APK file

    Returns:
        dict: Static analysis results
    """
    print("→ Extracting manifest details with Androguard.")

    try:
        set_log("SUCCESS")
        apk, dvm_list, _ = AnalyzeAPK(apk_path)

        package_name = apk.get_package()
        app_name = apk.get_app_name()

        all_permissions = apk.get_permissions()
        sensitive_perms = [
            perm for perm in all_permissions if perm in SENSITIVE_PERMISSIONS
        ]

        activities = apk.get_activities()
        services = apk.get_services()
        receivers = apk.get_receivers()
        providers = apk.get_providers()

        sensitive_apis = _detect_sensitive_apis(dvm_list)
        risk_score = _calculate_risk_score(all_permissions, sensitive_apis)

        result = {
            "package_name": package_name,
            "app_name": app_name,
            "permissions": all_permissions,
            "sensitive_permissions": sensitive_perms,
            "permission_count": len(all_permissions),
            "sensitive_permission_count": len(sensitive_perms),
            "activities": activities,
            "services": services,
            "receivers": receivers,
            "providers": providers,
            "component_count": len(activities) + len(services) + len(receivers),
            "sensitive_apis": sensitive_apis,
            "static_risk_score": risk_score,
            "risk_level": _get_risk_level(risk_score),
        }

        print(f"  ✓ Package: {package_name}")
        print(
            f"  ✓ Permissions: {len(all_permissions)} ({len(sensitive_perms)} sensitive)"
        )
        print(f"  ✓ Components: {result['component_count']}")
        print(f"  ✓ Static Risk Score: {risk_score}/100")

        return result
    except Exception as exception:
        print(f"  ✗ Error analyzing APK: {str(exception)}")

        # Return minimal data on error
        return {
            "package_name": "unknown",
            "app_name": "unknown",
            "permissions": [],
            "sensitive_permissions": [],
            "activities": [],
            "services": [],
            "receivers": [],
            "error": str(exception),
        }


def _detect_sensitive_apis(dvm_list: list[dex.DEX]) -> dict[str, list[str]]:
    """Detect usage of sensitive APIs in bytecode"""
    sensitive_apis = {
        "telephony": [],
        "location": [],
        "contacts": [],
        "sms": [],
        "network": [],
        "camera": [],
    }

    try:
        for d in dvm_list:
            for method in d.get_methods():
                class_name = method.get_class_name()
                method_name = method.get_name()

                # Telephony
                if "TelephonyManager" in class_name:
                    sensitive_apis["telephony"].append(method_name)

                # Location
                if "LocationManager" in class_name or "Location" in class_name:
                    sensitive_apis["location"].append(method_name)

                # Contacts
                if "ContactsContract" in class_name:
                    sensitive_apis["contacts"].append(method_name)

                # SMS
                if "SmsManager" in class_name:
                    sensitive_apis["sms"].append(method_name)

                # Network
                if "HttpURLConnection" in class_name or "Socket" in class_name:
                    sensitive_apis["network"].append(method_name)

                # Camera
                if "Camera" in class_name:
                    sensitive_apis["camera"].append(method_name)

        # Remove duplicates and limit list size
        for key in sensitive_apis:
            # Use Analysis object to maybe check cross-references if needed
            sensitive_apis[key] = list(set(sensitive_apis[key]))[:5]
    except Exception as exception:
        print(f"  ⚠ Could not analyse DEX method listing: {str(exception)}")

    return sensitive_apis


def _calculate_risk_score(
    permissions: list[str], sensitive_apis: dict[str, list[str]]
) -> int:
    """Calculate static risk score (0-100)"""
    score = 0

    # Permission-based scoring
    has_internet = "android.permission.INTERNET" in permissions
    has_contacts = "android.permission.READ_CONTACTS" in permissions
    has_location = any(
        p in permissions
        for p in [
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
        ]
    )
    has_sms = any(
        p in permissions
        for p in ["android.permission.READ_SMS", "android.permission.SEND_SMS"]
    )

    # High-risk combinations
    if has_internet and has_contacts:
        score += 25

    if has_internet and has_location:
        score += 20

    if has_sms:
        score += 20

    # Too many permissions
    if len(permissions) > 15:
        score += 15

    # API usage
    api_count = sum(len(apis) for apis in sensitive_apis.values())
    if api_count > 10:
        score += 20

    return min(score, 100)


def _get_risk_level(score: int) -> str:
    """Convert risk score to level"""
    if score >= 70:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    else:
        return "LOW"
