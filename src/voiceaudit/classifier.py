"""Small multinomial Naive Bayes used only to escalate calls to human review."""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

from voiceaudit.text import normalize


def features(text: str) -> list[str]:
    words = re.findall(r"[a-z']+", text)
    grams = words + [f"{a}_{b}" for a, b in zip(words, words[1:])]
    for word in words:
        padded = f"<{word}>"
        grams += [padded[i : i + 4] for i in range(len(padded) - 3)]
    return grams


class NaiveBayes:
    def __init__(self, examples: list[tuple[str, str]]):
        counts: dict[str, Counter] = defaultdict(Counter)
        docs: Counter = Counter()
        for label, text in examples:
            docs[label] += 1
            counts[label].update(features(normalize(text)))
        self.vocab = set().union(*counts.values())
        self.labels = sorted(docs)
        self.prior = {k: math.log(docs[k] / len(examples)) for k in self.labels}
        self.likelihood, self.unseen = {}, {}
        for label in self.labels:
            total = sum(counts[label].values()) + len(self.vocab)
            self.unseen[label] = math.log(1 / total)
            self.likelihood[label] = {
                g: math.log((c + 1) / total) for g, c in counts[label].items()
            }

    def predict(self, normalized: str) -> tuple[str, float]:
        grams = [g for g in features(normalized) if g in self.vocab]
        if not grams:
            return "safe", 0.0
        # Scaling by sqrt(n) tempers Naive Bayes over-confidence on long text.
        scale = 1 / math.sqrt(len(grams))
        scores = {
            label: self.prior[label]
            + scale * sum(self.likelihood[label].get(g, self.unseen[label]) for g in grams)
            for label in self.labels
        }
        top = max(scores.values())
        exp = {k: math.exp(v - top) for k, v in scores.items()}
        best = max(self.labels, key=exp.__getitem__)
        return best, exp[best] / sum(exp.values())


def load_examples(path: Path) -> list[tuple[str, str]]:
    with path.open(encoding="utf-8") as handle:
        return [(r["label"], r["text"]) for r in map(json.loads, handle)]
