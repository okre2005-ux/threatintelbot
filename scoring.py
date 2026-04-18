def calculate_threat_score(indicator):
    score = 0

    if indicator['source'] == 'virustotal':
        score += 40
    elif indicator['source'] == 'urlhaus':
        score += 35
    else:
        score += 10

    score += int(indicator.get('confidence', 0) * 0.3)

    if indicator.get('seen_count', 1) > 1:
        score += 20

    return score


if __name__ == "__main__":
    test = {'source': 'virustotal', 'confidence': 90, 'seen_count': 2}
    print("Score:", calculate_threat_score(test))