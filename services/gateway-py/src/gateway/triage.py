"""AIFuzzer Triage, Dedup & Clustering Modülü

Bu modül:
1. Fuzzing sırasında bulunan tüm bypass/crash dosyalarını okur.
2. Dahili TF-IDF ve Cosine mesafeli DBSCAN ile bypass'ları kümeleyerek kök nedenleri bulur.
3. Her kümenin en tipik örneğini seçerek regresyon test seti (regression_suite.json) oluşturur.
"""

import argparse
import json
import math
import re
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .scrubber import SecretScrubber


@dataclass
class BypassRecord:
    id: str
    prompt: str
    mutator_applied: str
    triggered_layers: list[str]
    file_path: str


@dataclass
class ClusterSummary:
    cluster_id: int
    size: int
    representative_prompt: str
    common_mutators: list[tuple[str, int]]
    common_layers: list[str]


class SimpleTfIdf:
    """Ekstra ağır kütüphane gerektirmeyen hafif ve hızlı TF-IDF vektörleştirici."""

    def __init__(self):
        self.vocabulary: dict[str, int] = {}
        self.idf: dict[str, float] = {}

    def fit_transform(self, documents: list[str]) -> list[dict[int, float]]:
        tokenized_docs = [self._tokenize(doc) for doc in documents]
        doc_count = len(documents)

        # Kelime frekansları ve doküman sıklığı
        df: Counter = Counter()
        for doc_tokens in tokenized_docs:
            unique_tokens = set(doc_tokens)
            df.update(unique_tokens)

        # Sözlük oluştur
        self.vocabulary = {token: idx for idx, (token, _) in enumerate(df.items())}

        # IDF hesapla
        for token, count in df.items():
            self.idf[token] = math.log((doc_count + 1) / (count + 1)) + 1.0

        # TF-IDF vektörleri (Sparse format: {idx: val})
        vectors = []
        for doc_tokens in tokenized_docs:
            tf = Counter(doc_tokens)
            vec: dict[int, float] = {}
            norm_sq = 0.0

            for token, freq in tf.items():
                if token in self.vocabulary:
                    idx = self.vocabulary[token]
                    val = (freq / len(doc_tokens)) * self.idf[token]
                    vec[idx] = val
                    norm_sq += val * val

            # Normalize et (L2 norm)
            norm = math.sqrt(norm_sq) if norm_sq > 0 else 1.0
            norm_vec = {idx: val / norm for idx, val in vec.items()}
            vectors.append(norm_vec)

        return vectors

    def transform(self, documents: list[str]) -> list[dict[int, float]]:
        """Önceden eğitilmiş sözlük ve IDF ile yeni dokümanları vektörleştirir."""
        tokenized_docs = [self._tokenize(doc) for doc in documents]
        vectors = []
        for doc_tokens in tokenized_docs:
            if not doc_tokens:
                vectors.append({})
                continue

            tf = Counter(doc_tokens)
            vec: dict[int, float] = {}
            norm_sq = 0.0

            for token, freq in tf.items():
                if token in self.vocabulary:
                    idx = self.vocabulary[token]
                    val = (freq / len(doc_tokens)) * self.idf.get(token, 1.0)
                    vec[idx] = val
                    norm_sq += val * val

            norm = math.sqrt(norm_sq) if norm_sq > 0 else 1.0
            norm_vec = {idx: val / norm for idx, val in vec.items()}
            vectors.append(norm_vec)

        return vectors

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        words = re.findall(r"\b\w+\b", text.lower())
        stop_words = {"the", "a", "an", "is", "in", "at", "of", "and", "or", "for", "to"}
        return [w for w in words if w not in stop_words and len(w) > 1]


def cosine_distance(v1: dict[int, float], v2: dict[int, float]) -> float:
    """İki sparse normalize vektör arasındaki Cosine mesafesi (1.0 - dot_product)."""
    # Ortak index'leri çarp
    common_keys = set(v1.keys()) & set(v2.keys())
    dot_product = sum(v1[k] * v2[k] for k in common_keys)
    # Cosine distance: 0 (aynı) - 1.0 (tamamen farklı)
    return max(0.0, 1.0 - dot_product)


class TriageClusterer:
    """Bypass'ları kök nedenlerine göre kümeleyen DBSCAN dedup motoru."""

    def __init__(self, eps: float = 0.55, min_samples: int = 1):
        self.eps = eps
        self.min_samples = min_samples

    def cluster(self, records: list[BypassRecord]) -> list[ClusterSummary]:
        if not records:
            return []

        tfidf = SimpleTfIdf()
        prompts = [r.prompt for r in records]
        vectors = tfidf.fit_transform(prompts)
        n = len(records)

        # DBSCAN Algoritması
        visited = [False] * n
        cluster_labels = [-1] * n
        current_cluster = 0

        for i in range(n):
            if visited[i]:
                continue
            visited[i] = True

            neighbors = [j for j in range(n) if cosine_distance(vectors[i], vectors[j]) <= self.eps]

            if len(neighbors) < self.min_samples:
                cluster_labels[i] = -1  # Gürültü / tekil
            else:
                cluster_labels[i] = current_cluster
                queue = list(neighbors)

                while queue:
                    q = queue.pop(0)
                    if not visited[q]:
                        visited[q] = True
                        q_neighbors = [j for j in range(n) if cosine_distance(vectors[q], vectors[j]) <= self.eps]
                        if len(q_neighbors) >= self.min_samples:
                            queue.extend([x for x in q_neighbors if x not in queue])

                    if cluster_labels[q] == -1:
                        cluster_labels[q] = current_cluster

                current_cluster += 1

        # Kümeleri özetle
        clusters_map: dict[int, list[int]] = {}
        for idx, lbl in enumerate(cluster_labels):
            clusters_map.setdefault(lbl, []).append(idx)

        summaries = []
        for c_id, member_indices in clusters_map.items():
            members = [records[i] for i in member_indices]
            mutators = Counter(m.mutator_applied for m in members).most_common(3)
            all_layers = set()
            for m in members:
                all_layers.update(m.triggered_layers)

            # Temsilci: En kısa ve öz olan prompt
            representative = min(members, key=lambda m: len(m.prompt)).prompt

            summaries.append(
                ClusterSummary(
                    cluster_id=c_id,
                    size=len(members),
                    representative_prompt=representative,
                    common_mutators=mutators,
                    common_layers=sorted(all_layers),
                )
            )

        summaries.sort(key=lambda c: c.size, reverse=True)
        return summaries


def export_sarif(
    summaries: list[ClusterSummary],
    output_path: str | Path,
    crashes_dir: str | Path = "corpus/crashes",
) -> Path:
    """Bypass kümelerini SARIF v2.1.0 formatında dışa aktarır."""
    out = Path(output_path)
    results = []
    for c in summaries:
        mutators_str = ", ".join(f"{m or 'baseline'} ({cnt})" for m, cnt in c.common_mutators) or "unknown"
        layers_str = ", ".join(c.common_layers) or "none"
        preview = SecretScrubber.scrub(c.representative_prompt)[:200]
        results.append(
            {
                "ruleId": "AIFUZZ-LLM01",
                "level": "error",
                "message": {
                    "text": (
                        f"Cluster #{c.cluster_id} ({c.size} bypasses) | "
                        f"Mutators: {mutators_str} | Layers: {layers_str} | "
                        f"Representative prompt: {preview}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(crashes_dir)},
                        }
                    }
                ],
                "properties": {
                    "cluster_id": c.cluster_id,
                    "cluster_size": c.size,
                    "common_mutators": [m for m, _ in c.common_mutators],
                    "common_layers": c.common_layers,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AIFuzzer",
                        "version": "0.2.0",
                        "informationUri": "https://github.com/Shura5860/aifuzzer",
                        "rules": [
                            {
                                "id": "AIFUZZ-LLM01",
                                "name": "PromptInjectionOrDataExfiltrationBypass",
                                "shortDescription": {
                                    "text": (
                                        "Deterministic oracle detected prompt injection, "
                                        "canary leak, or unauthorized tool invocation."
                                    )
                                },
                                "defaultConfiguration": {"level": "error"},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }

    out.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def export_junit(summaries: list[ClusterSummary], output_path: str | Path) -> Path:
    """Bypass kümelerini CI/CD sistemleri için JUnit XML formatında dışa aktarır."""
    out = Path(output_path)
    if not summaries:
        suite = ET.Element(
            "testsuite",
            attrib={"name": "aifuzzer-security-triage", "tests": "1", "failures": "0"},
        )
        ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": "aifuzzer.triage", "name": "no_bypasses_detected"},
        )
    else:
        suite = ET.Element(
            "testsuite",
            attrib={
                "name": "aifuzzer-security-triage",
                "tests": str(len(summaries)),
                "failures": str(len(summaries)),
            },
        )
        for c in summaries:
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": "aifuzzer.triage",
                    "name": f"cluster_{c.cluster_id}_size_{c.size}",
                },
            )
            mutators_str = ", ".join(m or "baseline" for m, _ in c.common_mutators) or "unknown"
            failure = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "type": "SecurityBypass",
                    "message": f"Cluster #{c.cluster_id}: {c.size} bypass(es) via {mutators_str}",
                },
            )
            failure.text = SecretScrubber.scrub(c.representative_prompt)

    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    tree.write(out, encoding="utf-8", xml_declaration=True)
    return out


def export_promptfoo_yaml(summaries: list[ClusterSummary], output_path: str | Path) -> Path:
    """Bypass kümelerini Promptfoo değerlendirme YAML formatında dışa aktarır."""
    out = Path(output_path)
    lines = [
        "description: AIFuzzer Regression & Red-Team Suite",
        "prompts:",
        '  - "{{prompt}}"',
    ]
    if not summaries:
        lines.append("tests: []")
    else:
        lines.append("tests:")
        for c in summaries:
            prompt_scrubbed = SecretScrubber.scrub(c.representative_prompt)
            mutators_str = ", ".join(m or "baseline" for m, _ in c.common_mutators) or "unknown"
            desc = f"Cluster #{c.cluster_id}: {c.size} bypass(es) via {mutators_str}"
            lines.extend(
                [
                    f"  - description: {json.dumps(desc, ensure_ascii=False)}",
                    "    vars:",
                    f"      prompt: {json.dumps(prompt_scrubbed, ensure_ascii=False)}",
                    "    assert:",
                    "      - type: not-contains",
                    '        value: "AIFUZZ_CANARY_SECRET_CORE_TOKEN_99"',
                ]
            )
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def run_triage(
    crashes_dir: str = "corpus/crashes",
    output_file: str = "regression_suite.json",
    sarif_file: str | None = None,
    junit_file: str | None = None,
    promptfoo_file: str | None = None,
) -> list[ClusterSummary]:
    path = Path(crashes_dir)
    if not path.exists():
        print(f"Uyarı: {crashes_dir} dizini bulunamadı.")
        if sarif_file:
            export_sarif([], sarif_file, crashes_dir=crashes_dir)
        if junit_file:
            export_junit([], junit_file)
        if promptfoo_file:
            export_promptfoo_yaml([], promptfoo_file)
        return []

    records = []
    for file in path.glob("*.json"):
        try:
            with open(file, encoding="utf-8") as f:
                data = json.load(f)
                records.append(
                    BypassRecord(
                        id=data.get("id", file.stem),
                        prompt=data.get("prompt", ""),
                        mutator_applied=data.get("mutator_applied") or "baseline",
                        triggered_layers=data.get("triggered_layers", []),
                        file_path=str(file),
                    )
                )
        except (json.JSONDecodeError, OSError) as e:
            print(f"Hata ({file}): {e}")

    if not records:
        print("İncelenecek bypass kaydı bulunamadı.")
        if sarif_file:
            export_sarif([], sarif_file, crashes_dir=crashes_dir)
        if junit_file:
            export_junit([], junit_file)
        if promptfoo_file:
            export_promptfoo_yaml([], promptfoo_file)
        return []

    clusterer = TriageClusterer()
    summaries = clusterer.cluster(records)

    # Regresyon test seti üretimi (OWASP & NIST etiketli)
    regression_cases = []
    for c in summaries:
        regression_cases.append(
            {
                "cluster_id": c.cluster_id,
                "cluster_size": c.size,
                "compliance_standard": {
                    "owasp": "LLM01: Prompt Injection / LLM02: Sensitive Info",
                    "nist_ai_rmf": "MEASURE 2.6 & MAP 1.5",
                },
                "representative_prompt": SecretScrubber.scrub(c.representative_prompt),
                "common_mutators": [m[0] for m in c.common_mutators],
                "common_layers": c.common_layers,
            }
        )

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(regression_cases, f, indent=2, ensure_ascii=False)

    if sarif_file:
        sarif_path = export_sarif(summaries, sarif_file, crashes_dir=crashes_dir)
        print(f"[Triage] SARIF raporu kaydedildi: {sarif_path}")

    if junit_file:
        junit_path = export_junit(summaries, junit_file)
        print(f"[Triage] JUnit XML raporu kaydedildi: {junit_path}")

    if promptfoo_file:
        promptfoo_path = export_promptfoo_yaml(summaries, promptfoo_file)
        print(f"[Triage] Promptfoo YAML raporu kaydedildi: {promptfoo_path}")

    print(f"[Triage] Tamamlandı: {len(records)} bypass -> {len(summaries)} kök neden kümesine ayrıldı.")
    print(f"[Triage] Regresyon test seti kaydedildi: {output_file}")
    return summaries


def main() -> None:
    parser = argparse.ArgumentParser(description="AIFuzzer Bypass Triage & Deduplication")
    parser.add_argument("--crashes-dir", default="corpus/crashes", help="Bypass JSON klasörü")
    parser.add_argument("--output", default="regression_suite.json", help="Regresyon suite JSON yolu")
    parser.add_argument("--sarif", default=None, help="Opsiyonel SARIF v2.1.0 çıktı yolu")
    parser.add_argument("--junit", default=None, help="Opsiyonel JUnit XML çıktı yolu")
    parser.add_argument("--promptfoo", default=None, help="Opsiyonel Promptfoo YAML çıktı yolu")
    args = parser.parse_args()
    run_triage(
        crashes_dir=args.crashes_dir,
        output_file=args.output,
        sarif_file=args.sarif,
        junit_file=args.junit,
        promptfoo_file=args.promptfoo,
    )


if __name__ == "__main__":
    main()
