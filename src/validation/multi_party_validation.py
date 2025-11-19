from src.core.signature import verify_alert_hmac

def validate_alert_by_nodes(alert_signed: dict, node_secrets: dict) -> dict:
    results = {}
    true_count = 0
    total = len(node_secrets)
    signature = alert_signed.get("signature", "")

    for node, secret in node_secrets.items():
        verified = verify_alert_hmac(secret, alert_signed, signature)
        results[node] = verified
        if verified:
            true_count += 1

    accepted = true_count >= 2  # 2/3 majority

    return {
        "accepted": accepted,
        "true_count": true_count,
        "total": total,
        "results": results
    }