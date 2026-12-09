import math

# Risk points per finding; the score decays smoothly instead of hitting 0 quickly.
WEIGHTS = {"High": 10, "Medium": 5, "Low": 2}
DECAY = 60.0


def score_breakdown(issues):
    counts = {"High": 0, "Medium": 0, "Low": 0}
    for issue in issues:
        sev = issue.get("severity")
        if sev in counts:
            counts[sev] += 1
    risk = sum(WEIGHTS[s] * n for s, n in counts.items())
    return counts, risk


def calculate_security_score(issues):
    """Score = 100 * exp(-risk / 60), risk = 10*High + 5*Medium + 2*Low.

    1 High -> 85, 3 High -> 61, 6 High + 1 Medium + 2 Low -> 32.
    Always between 0 and 100; more findings always means a lower score."""
    _, risk = score_breakdown(issues)
    return max(0, min(100, round(100 * math.exp(-risk / DECAY))))


def get_risk_label(score):
    if score >= 90:
        return "Low Risk"
    if score >= 70:
        return "Moderate Risk"
    if score >= 40:
        return "High Risk"
    return "Critical Risk"
