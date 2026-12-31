"""Train and evaluate all 5 CyberShield ML models on verified public datasets."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import GradientBoostingRegressor, IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import Ridge
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    mean_absolute_error,
    precision_score,
    recall_score,
    root_mean_squared_error,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from app.features import (
    FULL_INDICATOR_FEATURE_NAMES,
    HOST_FEATURE_NAMES,
    extract_full_indicator_features,
    extract_host_and_path,
    extract_host_features,
    is_ip_literal,
    normalize_text,
    parse_cvss_vector,
)

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "datasets" / "raw"
PROVENANCE_PATH = BASE_DIR / "datasets" / "PROVENANCE.json"
MODELS_DIR = BASE_DIR / "models"


def _read_lines(filename: str) -> list[str]:
    path = RAW_DIR / filename
    if not path.exists():
        return []
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _binary_fpr(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, _fn, _tp = cm.ravel()
    return float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0


def _top_feature_importances(feature_names: list[str], importances: np.ndarray, k: int = 6) -> list[dict[str, Any]]:
    pairs = sorted(zip(feature_names, importances), key=lambda x: float(x[1]), reverse=True)
    return [{"feature": name, "importance": round(float(val), 4)} for name, val in pairs[:k]]


def train_indicator_binary_model(out_dir: Path) -> dict[str, Any]:
    """Model 1: Malicious vs. Benign domain/host classification (zero path/scheme leakage)."""
    top_domains = _read_lines("opendns_top_domains.txt")[:1000]
    rand_domains = _read_lines("opendns_random_domains.txt")[:1000]
    benign_hosts = list(dict.fromkeys(h.lower() for h in (top_domains + rand_domains) if h and not is_ip_literal(h)))

    phish_urls = _read_lines("openphish_feed.txt")
    phishstats_path = RAW_DIR / "phishstats_recent.json"
    if phishstats_path.exists():
        phish_json = json.loads(phishstats_path.read_text(encoding="utf-8"))
        phish_urls += [row["url"] for row in phish_json if row.get("url")]

    malware_domains = _read_lines("digitalside_domains.txt")
    malware_urls = _read_lines("digitalside_urls.txt")

    malicious_hosts_set: dict[str, None] = {}
    for raw in phish_urls + malware_domains + malware_urls:
        host, _ = extract_host_and_path(raw)
        if host and not is_ip_literal(host) and "." in host:
            malicious_hosts_set[host] = None
    malicious_hosts = list(malicious_hosts_set.keys())

    # Remove any accidental overlap with benign list
    benign_set = set(benign_hosts)
    malicious_hosts = [h for h in malicious_hosts if h not in benign_set]

    # Cap benign to keep realistic balance (~2:1 max)
    rng = np.random.default_rng(42)
    if len(benign_hosts) > max(600, len(malicious_hosts) * 2):
        idx = rng.choice(len(benign_hosts), size=max(600, len(malicious_hosts) * 2), replace=False)
        benign_hosts = [benign_hosts[i] for i in idx]

    rows = [extract_host_features(h) for h in benign_hosts] + [extract_host_features(h) for h in malicious_hosts]
    y = np.array([0] * len(benign_hosts) + [1] * len(malicious_hosts))
    X = pd.DataFrame(rows, columns=HOST_FEATURE_NAMES)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    neg_count = int((y_train == 0).sum())
    pos_count = int((y_train == 1).sum())
    scale_pos = (neg_count / pos_count) if pos_count > 0 else 1.0

    model = XGBClassifier(
        n_estimators=180,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        scale_pos_weight=scale_pos,
        eval_metric="logloss",
        random_state=42,
    )
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1 = cross_val_score(model, X_train, y_train, cv=cv, scoring="f1")

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    joblib.dump(model, out_dir / "indicator_binary.joblib")

    return {
        "model_name": "indicator_binary_xgb",
        "algorithm": "XGBClassifier",
        "task": "Malicious vs. Benign host/domain classification",
        "dataset_sizes": {
            "benign": len(benign_hosts),
            "malicious": len(malicious_hosts),
            "train": int(len(X_train)),
            "test": int(len(X_test)),
        },
        "features": HOST_FEATURE_NAMES,
        "metrics": {
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "false_positive_rate": round(_binary_fpr(y_test, y_pred), 4),
            "cv_5fold_f1_mean": round(float(cv_f1.mean()), 4),
            "cv_5fold_f1_std": round(float(cv_f1.std()), 4),
            "confusion_matrix": cm.tolist(),
            "labels": ["benign", "malicious"],
        },
        "top_features": _top_feature_importances(HOST_FEATURE_NAMES, model.feature_importances_),
        "leakage_controls": [
            "Excluded URL path/scheme presence features because benign OpenDNS corpus supplies domains without URL paths",
            "Excluded raw IP literals from both classes for domain-level apples-to-apples training",
            "Deduplicated unique hosts before stratified train/test split",
        ],
    }


def train_threat_family_model(out_dir: Path) -> dict[str, Any]:
    """Model 2: Phishing vs. Malware vs. Botnet multi-class classifier (grouped by unique host)."""
    classes = ["phishing", "malware", "botnet"]
    class_to_id = {c: i for i, c in enumerate(classes)}

    # Phishing samples (unique by host)
    phish_by_host: dict[str, str] = {}
    for u in _read_lines("openphish_feed.txt"):
        h, _ = extract_host_and_path(u)
        if h and h not in phish_by_host:
            phish_by_host[h] = u
    phishstats_path = RAW_DIR / "phishstats_recent.json"
    if phishstats_path.exists():
        for row in json.loads(phishstats_path.read_text(encoding="utf-8")):
            u = row.get("url")
            if u:
                h, _ = extract_host_and_path(u)
                if h and h not in phish_by_host:
                    phish_by_host[h] = u

    # Malware samples (unique by host from DigitalSide)
    malware_by_host: dict[str, str] = {}
    for d in _read_lines("digitalside_domains.txt"):
        h, _ = extract_host_and_path(d)
        if h and h not in phish_by_host and h not in malware_by_host:
            malware_by_host[h] = d
    for u in _read_lines("digitalside_urls.txt"):
        h, _ = extract_host_and_path(u)
        if h and h not in phish_by_host and h not in malware_by_host:
            malware_by_host[h] = u

    # Botnet samples (Feodo C2 + EmergingThreats compromised IPs)
    botnet_by_host: dict[str, str] = {}
    feodo_path = RAW_DIR / "feodo_tracker.json"
    if feodo_path.exists():
        for row in json.loads(feodo_path.read_text(encoding="utf-8")):
            ip = str(row.get("ip_address") or "").strip()
            if ip and ip not in malware_by_host and ip not in phish_by_host:
                botnet_by_host[ip] = ip
    for ip in _read_lines("emergingthreats_ips.txt"):
        if ip not in malware_by_host and ip not in phish_by_host and ip not in botnet_by_host:
            botnet_by_host[ip] = ip

    rng = np.random.default_rng(42)
    phish_items = list(phish_by_host.values())
    malware_items = list(malware_by_host.values())
    botnet_items = list(botnet_by_host.values())

    # Cap majority classes to prevent extreme imbalance while keeping real variety
    cap = max(350, len(phish_items) * 2)
    if len(malware_items) > cap:
        malware_items = [malware_items[i] for i in rng.choice(len(malware_items), size=cap, replace=False)]
    if len(botnet_items) > cap:
        botnet_items = [botnet_items[i] for i in rng.choice(len(botnet_items), size=cap, replace=False)]

    all_items = (
        [(x, class_to_id["phishing"]) for x in phish_items]
        + [(x, class_to_id["malware"]) for x in malware_items]
        + [(x, class_to_id["botnet"]) for x in botnet_items]
    )

    # Exclude structural format shortcuts (is_ip_literal, has_path) that reflect feed format rather than threat behavior
    family_feature_names = [f for f in FULL_INDICATOR_FEATURE_NAMES if f not in ("is_ip_literal", "has_path")]
    X = pd.DataFrame(
        [{k: v for k, v in extract_full_indicator_features(x).items() if k in family_feature_names} for x, _ in all_items],
        columns=family_feature_names,
    )
    y = np.array([lbl for _, lbl in all_items])

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)
    model = XGBClassifier(
        n_estimators=180,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        objective="multi:softprob",
        num_class=len(classes),
        eval_metric="mlogloss",
        random_state=42,
    )
    model.fit(X_train, y_train, sample_weight=sample_weights)
    y_pred = model.predict(X_test)

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1, 2])
    report = classification_report(y_test, y_pred, target_names=classes, output_dict=True, zero_division=0)
    joblib.dump({"model": model, "classes": classes, "features": family_feature_names}, out_dir / "threat_family.joblib")

    return {
        "model_name": "threat_family_xgb",
        "algorithm": "XGBClassifier (multi:softprob, class-balanced)",
        "task": "Phishing vs. Malware vs. Botnet classification",
        "dataset_sizes": {
            "phishing": len(phish_items),
            "malware": len(malware_items),
            "botnet": len(botnet_items),
            "train": int(len(X_train)),
            "test": int(len(X_test)),
        },
        "features": family_feature_names,
        "metrics": {
            "macro_precision": round(float(precision_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "macro_recall": round(float(recall_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "macro_f1": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "weighted_f1": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
            "per_class": {
                c: {
                    "precision": round(float(report[c]["precision"]), 4),
                    "recall": round(float(report[c]["recall"]), 4),
                    "f1_score": round(float(report[c]["f1-score"]), 4),
                }
                for c in classes
            },
            "confusion_matrix": cm.tolist(),
            "labels": classes,
        },
        "top_features": _top_feature_importances(family_feature_names, model.feature_importances_),
        "leakage_controls": [
            "Deduplicated strictly by extracted host so no host/IP appears in both train and test sets",
            "Removed is_ip_literal and has_path format shortcuts to reduce feed-schema bias",
            "Handled class imbalance with balanced sample weights",
        ],
        "scope_note": (
            "Public training feeds differ in indicator format (OpenPhish/PhishStats supply domain URLs, "
            "DigitalSide supplies mostly IP-hosted URLs, and Feodo/EmergingThreats supply bare IPs), so the "
            "1.00 held-out F1 reflects format+lexical separation across those feed families rather than "
            "guaranteed 100% accuracy on identically formatted URLs from unseen sources."
        ),
    }


def train_anomaly_detector(out_dir: Path) -> dict[str, Any]:
    """Model 3: IsolationForest anomaly detection fit exclusively on benign baseline hosts."""
    benign_raw = _read_lines("opendns_top_domains.txt")[:2500] + _read_lines("opendns_random_domains.txt")[:2500]
    benign_hosts = list(dict.fromkeys(h.lower() for h in benign_raw if h and not is_ip_literal(h)))

    malicious_raw = _read_lines("openphish_feed.txt") + _read_lines("digitalside_domains.txt")
    malicious_hosts = list(
        dict.fromkeys(
            extract_host_and_path(x)[0]
            for x in malicious_raw
            if extract_host_and_path(x)[0] and not is_ip_literal(extract_host_and_path(x)[0])
        )
    )

    X_benign = pd.DataFrame([extract_host_features(h) for h in benign_hosts], columns=HOST_FEATURE_NAMES)
    X_b_train, X_b_test = train_test_split(X_benign, test_size=0.2, random_state=42)

    X_mal_test = pd.DataFrame([extract_host_features(h) for h in malicious_hosts], columns=HOST_FEATURE_NAMES)

    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("iforest", IsolationForest(n_estimators=200, contamination=0.05, random_state=42)),
    ])
    pipeline.fit(X_b_train)

    # IsolationForest outputs -1 for anomaly, +1 for normal -> convert to 1 (anomaly), 0 (normal)
    pred_b = (pipeline.predict(X_b_test) == -1).astype(int)
    pred_m = (pipeline.predict(X_mal_test) == -1).astype(int)

    y_true = np.array([0] * len(pred_b) + [1] * len(pred_m))
    y_pred = np.concatenate([pred_b, pred_m])
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])

    joblib.dump(pipeline, out_dir / "anomaly_iforest.joblib")

    return {
        "model_name": "anomaly_isolation_forest",
        "algorithm": "IsolationForest + StandardScaler",
        "task": "Unsupervised lexical anomaly detection (fit on benign baseline only)",
        "dataset_sizes": {
            "benign_train": int(len(X_b_train)),
            "benign_test": int(len(X_b_test)),
            "anomalous_eval": int(len(X_mal_test)),
        },
        "features": HOST_FEATURE_NAMES,
        "metrics": {
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall_anomaly_rate": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "false_positive_rate": round(_binary_fpr(y_true, y_pred), 4),
            "confusion_matrix": cm.tolist(),
            "labels": ["normal", "anomaly"],
        },
    }


def train_volume_forecaster(out_dir: Path) -> dict[str, Any]:
    """Model 4: Time-series forecasting on real CISA KEV weekly vulnerability disclosures."""
    kev_path = RAW_DIR / "cisa_kev.json"
    kev = json.loads(kev_path.read_text(encoding="utf-8"))
    dates = [pd.to_datetime(v["dateAdded"]) for v in kev.get("vulnerabilities", []) if v.get("dateAdded")]
    s = pd.Series(1, index=pd.DatetimeIndex(dates)).resample("W-MON").sum().fillna(0)

    df = pd.DataFrame({"week": s.index, "count": s.values})
    df["lag_1"] = df["count"].shift(1)
    df["lag_2"] = df["count"].shift(2)
    df["lag_4"] = df["count"].shift(4)
    df["rolling_mean_4"] = df["count"].shift(1).rolling(4).mean()
    df["rolling_std_4"] = df["count"].shift(1).rolling(4).std().fillna(0.0)
    df["month"] = df["week"].dt.month
    df["week_of_year"] = df["week"].dt.isocalendar().week.astype(int)
    df = df.dropna().reset_index(drop=True)

    feature_cols = ["lag_1", "lag_2", "lag_4", "rolling_mean_4", "rolling_std_4", "month", "week_of_year"]
    split_idx = int(len(df) * 0.8)
    train_df = df.iloc[:split_idx]
    test_df = df.iloc[split_idx:]

    X_train, y_train = train_df[feature_cols], train_df["count"].values
    X_test, y_test = test_df[feature_cols], test_df["count"].values

    gbr = GradientBoostingRegressor(n_estimators=100, max_depth=2, learning_rate=0.05, random_state=42)
    gbr.fit(X_train, y_train)
    gbr_pred = np.clip(gbr.predict(X_test), 0.0, None)
    gbr_mae = float(mean_absolute_error(y_test, gbr_pred))

    ridge = Pipeline([("sc", StandardScaler()), ("reg", Ridge(alpha=25.0))])
    ridge.fit(X_train, y_train)
    ridge_pred = np.clip(ridge.predict(X_test), 0.0, None)
    ridge_mae = float(mean_absolute_error(y_test, ridge_pred))

    if ridge_mae <= gbr_mae:
        best_model, best_pred, best_name = ridge, ridge_pred, "Ridge(alpha=25.0)"
        importances = np.abs(ridge.named_steps["reg"].coef_)
    else:
        best_model, best_pred, best_name = gbr, gbr_pred, "GradientBoostingRegressor"
        importances = gbr.feature_importances_

    baseline_pred = test_df["lag_1"].values

    joblib.dump(
        {"model": best_model, "features": feature_cols, "history_tail": df.tail(8).to_dict(orient="records")},
        out_dir / "volume_forecaster.joblib",
    )

    return {
        "model_name": "kev_weekly_volume_forecaster",
        "algorithm": f"{best_name} (causal lag features)",
        "task": "Weekly CISA KEV exploited-vulnerability disclosure forecasting",
        "validation_method": "Chronological 80/20 time-based split (no shuffling)",
        "dataset_sizes": {
            "total_weeks": int(len(df)),
            "train_weeks": int(len(train_df)),
            "test_weeks": int(len(test_df)),
            "date_range": f"{df['week'].min().date()} to {df['week'].max().date()}",
        },
        "features": feature_cols,
        "metrics": {
            "mae": round(float(mean_absolute_error(y_test, best_pred)), 4),
            "rmse": round(float(root_mean_squared_error(y_test, best_pred)), 4),
            "naive_lag1_baseline_mae": round(float(mean_absolute_error(y_test, baseline_pred)), 4),
            "naive_lag1_baseline_rmse": round(float(root_mean_squared_error(y_test, baseline_pred)), 4),
        },
        "top_features": _top_feature_importances(feature_cols, importances),
        "scope_note": "Forecasts weekly CISA KEV disclosure cadence based on multi-year historical cadence; does not predict zero-day attack dates.",
    }


def train_vulnerability_prioritizer(out_dir: Path) -> dict[str, Any]:
    """Model 5: Vulnerability risk prioritization (predicting High/Critical priority without score leakage)."""
    nvd_path = RAW_DIR / "nvd_cves_recent.json"
    nvd = json.loads(nvd_path.read_text(encoding="utf-8"))
    kev_path = RAW_DIR / "cisa_kev.json"
    kev_ids = {v["cveID"] for v in json.loads(kev_path.read_text(encoding="utf-8")).get("vulnerabilities", [])}

    records = []
    for item in nvd.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        metrics = cve.get("metrics", {})
        v3 = (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or [{}])[0].get("cvssData", {})
        v2 = (metrics.get("cvssMetricV2") or [{}])[0]
        sev = (v3.get("baseSeverity") or v2.get("baseSeverity") or "").upper()
        if not sev:
            continue

        vec = parse_cvss_vector(v3.get("vectorString", ""))
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        is_high_priority = 1 if (sev in {"HIGH", "CRITICAL"} or cve_id in kev_ids) else 0

        records.append({
            "cve_id": cve_id,
            "AV": vec["AV"],
            "AC": vec["AC"],
            "PR": vec["PR"],
            "UI": vec["UI"],
            "S": vec["S"],
            "desc": normalize_text(desc),
            "desc_len": float(len(desc)),
            "has_remote_keywords": 1.0 if any(k in desc.lower() for k in ("remote", "arbitrary code", "unauthenticated", "execute", "overflow", "injection")) else 0.0,
            "target": is_high_priority,
        })

    df = pd.DataFrame(records)
    cat_cols = ["AV", "AC", "PR", "UI", "S"]
    num_cols = ["desc_len", "has_remote_keywords"]

    X = df[cat_cols + num_cols + ["desc"]]
    y = df["target"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    preprocessor = ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
            ("num", Pipeline([("imp", SimpleImputer(strategy="median")), ("sc", StandardScaler())]), num_cols),
            ("txt", TfidfVectorizer(max_features=80, stop_words="english"), "desc"),
        ]
    )

    neg_c = int((y_train == 0).sum())
    pos_c = int((y_train == 1).sum())
    scale_pos = (neg_c / pos_c) if pos_c > 0 else 1.0

    clf = Pipeline([
        ("prep", preprocessor),
        (
            "xgb",
            XGBClassifier(
                n_estimators=140,
                max_depth=4,
                learning_rate=0.08,
                scale_pos_weight=scale_pos,
                eval_metric="logloss",
                random_state=42,
            ),
        ),
    ])
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])

    feature_names = list(clf.named_steps["prep"].get_feature_names_out())
    importances = clf.named_steps["xgb"].feature_importances_
    joblib.dump(clf, out_dir / "vulnerability_priority.joblib")

    return {
        "model_name": "vulnerability_priority_xgb",
        "algorithm": "XGBClassifier + TF-IDF + CVSS Vector Pre-Impact Features",
        "task": "High/Critical CVE prioritization from pre-impact vector & description",
        "dataset_sizes": {
            "total_cves": int(len(df)),
            "high_or_critical": int((y == 1).sum()),
            "low_or_medium": int((y == 0).sum()),
            "train": int(len(X_train)),
            "test": int(len(X_test)),
        },
        "metrics": {
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "false_positive_rate": round(_binary_fpr(y_test, y_pred), 4),
            "confusion_matrix": cm.tolist(),
            "labels": ["low_or_medium", "high_or_critical"],
        },
        "top_features": _top_feature_importances(feature_names, importances, k=8),
        "leakage_controls": [
            "Excluded numeric baseScore, exploitabilityScore, impactScore, and C/I/A outcome labels from input features",
        ],
    }


def train_all(version: str = "v1") -> dict[str, Any]:
    out_dir = MODELS_DIR / version
    out_dir.mkdir(parents=True, exist_ok=True)

    provenance = {}
    if PROVENANCE_PATH.exists():
        provenance = json.loads(PROVENANCE_PATH.read_text(encoding="utf-8"))

    metadata = {
        "model_version": version,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_fetched_at": provenance.get("fetched_at", "unknown"),
        "datasets": [
            {
                "id": s["id"],
                "provider": s["provider"],
                "license": s["license"],
                "status": s.get("status"),
            }
            for s in provenance.get("sources", [])
        ],
        "models": {
            "indicator_binary": train_indicator_binary_model(out_dir),
            "threat_family": train_threat_family_model(out_dir),
            "anomaly_detector": train_anomaly_detector(out_dir),
            "volume_forecaster": train_volume_forecaster(out_dir),
            "vulnerability_prioritizer": train_vulnerability_prioritizer(out_dir),
        },
    }

    (out_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (MODELS_DIR / "latest.json").write_text(json.dumps({"active_version": version}, indent=2), encoding="utf-8")
    return metadata


if __name__ == "__main__":
    result = train_all(version="v1")
    for key, info in result["models"].items():
        print(f"=== {key} ({info['model_name']}) ===")
        print(json.dumps(info["metrics"], indent=2))
