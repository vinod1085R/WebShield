"""
WebShield risk scoring engine.

Calculates a transparent configuration-risk score from
security findings produced by WebShield's analyzers.
"""

SEVERITY_DEDUCTIONS = {
    "High": 20,
    "Medium": 10,
    "Low": 5,
    "Informational": 0,
}


def calculate_security_score(findings):
    """
    Calculate a security score from 0 to 100.

    Args:
        findings: A list of finding dictionaries containing severity.

    Returns:
        A dictionary containing the score, rating, and breakdown.
    """
    score = 100
    breakdown = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }

    deductions = []

    for finding in findings:
        severity = finding.get("severity", "Informational")

        if severity not in SEVERITY_DEDUCTIONS:
            severity = "Informational"

        deduction = SEVERITY_DEDUCTIONS[severity]

        breakdown[severity] += 1
        score -= deduction

        deductions.append({
            "title": finding.get("title", "Untitled finding"),
            "severity": severity,
            "points_deducted": deduction,
        })

    score = max(0, min(100, score))

    if score >= 90:
        rating = "Excellent"
    elif score >= 75:
        rating = "Good"
    elif score >= 50:
        rating = "Needs Improvement"
    elif score >= 25:
        rating = "Poor"
    else:
        rating = "Critical"

    return {
        "score": score,
        "rating": rating,
        "total_findings": len(findings),
        "severity_breakdown": breakdown,
        "deductions": deductions,
    }