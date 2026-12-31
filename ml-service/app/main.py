"""CyberShield FastAPI ML Inference, Metrics, Forecasting & Retraining Service."""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from app.features import (
    HOST_FEATURE_NAMES,
    extract_full_indicator_features,
    extract_host_and_path,
    extract_host_features,
    is_ip_literal,
    normalize_text,
    parse_cvss_vector,
)
from app.train import MODELS_DIR, train_all
from scripts import fetch_datasets

VERSION_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
_retrain_lock = threading.Lock()


class IndicatorPredictRequest(BaseModel):
    indicator: str = Field(..., min_length=2, max_length=2048, description="Domain, URL, or IPv4 indicator")
    source: str | None = Field(default=None, max_length=120, description="Optional feed or user source label")


class VulnerabilityPredictRequest(BaseModel):
    cve_id: str | None = Field(default=None, max_length=40, description="Optional CVE identifier")
    description: str = Field(..., min_length=5, max_length=8000, description="Vulnerability description text")
    cvss_vector: str | None = Field(default=None, max_length=160, description="Optional CVSS v3.x vector string")
    is_kev: bool = Field(default=False, description="Whether listed in CISA Known Exploited Vulnerabilities")


class RetrainRequest(BaseModel):
    fetch_fresh: bool = Field(default=False, description="Re-download public feeds before retraining")
    version: str | None = Field(default=None, max_length=32, description="Optional target model version (e.g. v2)")


class ModelRegistry:
    """Thread-safe container holding the active versioned joblib artifacts and metadata."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.active_version: str | None = None
        self.metadata: dict[str, Any] = {}
        self.indicator_binary: Any = None
        self.threat_family_bundle: dict[str, Any] = {}
        self.anomaly_detector: Any = None
        self.volume_forecaster_bundle: dict[str, Any] = {}
        self.vulnerability_prioritizer: Any = None

    def load_active(self) -> str:
        latest_path = MODELS_DIR / "latest.json"
        if not latest_path.exists():
            raise FileNotFoundError(f"Missing active model pointer at {latest_path}. Run training first.")
        latest = json.loads(latest_path.read_text(encoding="utf-8"))
        version = latest.get("active_version")
        if not version or not VERSION_PATTERN.match(version):
            raise ValueError(f"Invalid active_version in latest.json: {version!r}")

        version_dir = MODELS_DIR / version
        meta_path = version_dir / "metadata.json"
        if not meta_path.exists():
            raise FileNotFoundError(f"Missing metadata.json for version {version}")

        metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        indicator_binary = joblib.load(version_dir / "indicator_binary.joblib")
        threat_family_bundle = joblib.load(version_dir / "threat_family.joblib")
        anomaly_detector = joblib.load(version_dir / "anomaly_iforest.joblib")
        volume_forecaster_bundle = joblib.load(version_dir / "volume_forecaster.joblib")
        vulnerability_prioritizer = joblib.load(version_dir / "vulnerability_priority.joblib")

        with self._lock:
            self.active_version = version
            self.metadata = metadata
            self.indicator_binary = indicator_binary
            self.threat_family_bundle = threat_family_bundle
            self.anomaly_detector = anomaly_detector
            self.volume_forecaster_bundle = volume_forecaster_bundle
            self.vulnerability_prioritizer = vulnerability_prioritizer

        return version

    def ensure_loaded(self) -> None:
        if self.active_version is None:
            self.load_active()


registry = ModelRegistry()

app = FastAPI(
    title="CyberShield ML Service",
    version="1.0.0",
    description="Real-time threat classification, anomaly detection, KEV volume forecasting, and vulnerability prioritization.",
)


@app.on_event("startup")
def _startup_load_models() -> None:
    try:
        registry.load_active()
    except FileNotFoundError:
        # Allows health endpoint to report uninitialized state cleanly before initial training
        pass


def _next_auto_version() -> str:
    existing_nums = []
    if MODELS_DIR.exists():
        for p in MODELS_DIR.iterdir():
            if p.is_dir() and re.match(r"^v(\d+)$", p.name):
                existing_nums.append(int(p.name[1:]))
    next_num = (max(existing_nums) + 1) if existing_nums else 1
    return f"v{next_num}"


def _risk_level(prob: float, is_anomalous: bool, host_is_ip: bool) -> str:
    if prob >= 0.85:
        return "critical"
    if prob >= 0.65:
        return "high"
    if prob >= 0.40 or is_anomalous or host_is_ip:
        return "medium"
    return "low"


def _top_contributing_features(
    feature_names: list[str],
    importances: np.ndarray,
    feature_values: dict[str, Any],
    limit: int = 5,
) -> list[dict[str, Any]]:
    ranked = sorted(
        zip(feature_names, [float(x) for x in importances]),
        key=lambda item: item[1],
        reverse=True,
    )
    results = []
    for name, weight in ranked[:limit]:
        val = feature_values.get(name, 0)
        results.append(
            {
                "feature": name,
                "value": round(float(val), 4) if isinstance(val, (int, float, np.floating, np.integer)) else val,
                "model_importance": round(weight, 4),
            }
        )
    return results


@app.get("/health")
def health() -> dict[str, Any]:
    try:
        registry.ensure_loaded()
    except FileNotFoundError:
        return {
            "status": "degraded",
            "service": "cybershield-ml",
            "models_loaded": False,
            "detail": "Trained model artifacts not found; call POST /retrain or run python -m app.train.",
        }

    with registry._lock:
        loaded_models = list(registry.metadata.get("models", {}).keys())
        return {
            "status": "ok",
            "service": "cybershield-ml",
            "models_loaded": True,
            "model_version": registry.active_version,
            "trained_at": registry.metadata.get("trained_at"),
            "loaded_models": loaded_models,
        }


@app.get("/metrics")
def metrics() -> dict[str, Any]:
    try:
        registry.ensure_loaded()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    with registry._lock:
        return registry.metadata


@app.post("/predict/indicator")
def predict_indicator(req: IndicatorPredictRequest) -> dict[str, Any]:
    try:
        registry.ensure_loaded()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    raw = req.indicator.strip()
    host, _ = extract_host_and_path(raw)
    if not host:
        raise HTTPException(status_code=422, detail="Could not extract a valid domain, URL host, or IPv4 address.")

    host_feats = extract_host_features(raw)
    full_feats = extract_full_indicator_features(raw)
    host_is_ip = is_ip_literal(host)

    with registry._lock:
        version = registry.active_version
        binary_model = registry.indicator_binary
        family_bundle = registry.threat_family_bundle
        anomaly_model = registry.anomaly_detector

    X_host = pd.DataFrame([host_feats], columns=HOST_FEATURE_NAMES)
    mal_prob = float(binary_model.predict_proba(X_host)[0, 1])

    family_features = family_bundle["features"]
    family_classes = family_bundle["classes"]
    family_model = family_bundle["model"]
    X_family = pd.DataFrame([{k: full_feats[k] for k in family_features}], columns=family_features)
    family_probs_arr = family_model.predict_proba(X_family)[0]
    family_probs = {cls: round(float(p), 4) for cls, p in zip(family_classes, family_probs_arr)}
    top_family = family_classes[int(np.argmax(family_probs_arr))]

    anomaly_label = int(anomaly_model.predict(X_host)[0])
    anomaly_decision = float(anomaly_model.decision_function(X_host)[0])
    is_anomalous = anomaly_label == -1

    if host_is_ip:
        prediction_category = top_family if top_family == "botnet" or is_anomalous else "network_ip_indicator"
    elif mal_prob >= 0.5:
        prediction_category = top_family
    elif is_anomalous:
        prediction_category = "suspicious_anomaly"
    else:
        prediction_category = "benign"

    risk_level = _risk_level(mal_prob, is_anomalous, host_is_ip)

    if host_is_ip:
        contributing = _top_contributing_features(
            family_features, family_model.feature_importances_, full_feats, limit=5
        )
        model_name = "threat_family_xgb + anomaly_iforest"
        explanation = (
            f"Input '{host}' is an IPv4 literal. Domain-lexical binary probability ({mal_prob:.2%}) has limited "
            f"scope for raw IPs; multi-class indicator analyzer assigns '{top_family}' ({family_probs[top_family]:.2%}) "
            f"and IsolationForest flags anomaly={is_anomalous}."
        )
    else:
        contributing = _top_contributing_features(
            HOST_FEATURE_NAMES, binary_model.feature_importances_, host_feats, limit=5
        )
        model_name = "indicator_binary_xgb + threat_family_xgb + anomaly_iforest"
        explanation = (
            f"Lexical/structural analysis on host '{host}' yields a {mal_prob:.2%} malicious probability. "
            f"Threat-family classifier favors '{top_family}' ({family_probs[top_family]:.2%}); "
            f"benign-baseline IsolationForest anomaly={is_anomalous}."
        )

    action_map = {
        "critical": "Escalate immediately to SOC analyst, correlate in SIEM/EDR, and prepare administrator-approved block rule.",
        "high": "Quarantine or alert on matching outbound DNS/HTTP traffic and verify host reputation with active CTI feeds.",
        "medium": "Monitor indicator in passive IDS/DNS logs and enrich with WHOIS/ASN/OTX context before blocking.",
        "low": "No immediate containment required; retain telemetry for baseline auditing.",
    }

    return {
        "indicator": raw,
        "extracted_host": host,
        "is_ip_literal": host_is_ip,
        "source": req.source,
        "prediction_category": prediction_category,
        "malicious_probability": round(mal_prob, 4),
        "risk_level": risk_level,
        "threat_family": {
            "predicted": top_family,
            "probabilities": family_probs,
        },
        "anomaly": {
            "is_anomalous": is_anomalous,
            "anomaly_score": round(-anomaly_decision, 4),
        },
        "model_name": model_name,
        "model_version": version,
        "top_contributing_features": contributing,
        "predicted_at": datetime.now(timezone.utc).isoformat(),
        "explanation": explanation,
        "recommended_action": action_map[risk_level],
    }


@app.post("/predict/vulnerability")
def predict_vulnerability(req: VulnerabilityPredictRequest) -> dict[str, Any]:
    try:
        registry.ensure_loaded()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    parsed = parse_cvss_vector(req.cvss_vector)
    desc_clean = normalize_text(req.description)
    has_remote = int(
        any(k in desc_clean.lower() for k in ("remote", "unauthenticated", "arbitrary code", "execute", "overflow"))
    )

    row = pd.DataFrame(
        [
            {
                "AV": parsed["AV"],
                "AC": parsed["AC"],
                "PR": parsed["PR"],
                "UI": parsed["UI"],
                "S": parsed["S"],
                "desc_len": len(desc_clean),
                "has_remote_keywords": has_remote,
                "desc": desc_clean,
            }
        ]
    )

    with registry._lock:
        version = registry.active_version
        vuln_pipe = registry.vulnerability_prioritizer

    prob = float(vuln_pipe.predict_proba(row)[0, 1])

    if req.is_kev or prob >= 0.85:
        priority_level = "critical"
    elif prob >= 0.55:
        priority_level = "high"
    elif prob >= 0.35:
        priority_level = "medium"
    else:
        priority_level = "low"

    prep = vuln_pipe.named_steps["prep"]
    xgb = vuln_pipe.named_steps["xgb"]
    transformed = prep.transform(row)
    feat_names = list(prep.get_feature_names_out())
    importances = xgb.feature_importances_
    row_dense = transformed.toarray()[0] if hasattr(transformed, "toarray") else np.asarray(transformed)[0]

    # Pick features present on this CVE ordered by model importance
    active_feats = [
        {
            "feature": str(name),
            "value": round(float(val), 4),
            "model_importance": round(float(imp), 4),
        }
        for name, val, imp in sorted(
            zip(feat_names, row_dense, importances),
            key=lambda x: x[2] if abs(x[1]) > 0 else 0.0,
            reverse=True,
        )
        if abs(float(val)) > 0
    ][:5]

    action_map = {
        "critical": "Prioritize emergency patching or compensating WAF/network controls immediately (active exploitation or critical vector profile).",
        "high": "Schedule expedited remediation in current patch window and verify affected asset exposure.",
        "medium": "Include in standard patch cycle and monitor vendor advisories for exploit PoCs.",
        "low": "Track in vulnerability backlog; review during routine maintenance.",
    }

    kev_note = " Listed in CISA KEV (known active exploitation)." if req.is_kev else ""
    explanation = (
        f"Pre-impact CVSS vector (AV={parsed['AV']}, AC={parsed['AC']}, PR={parsed['PR']}, UI={parsed['UI']}) "
        f"and description NLP classifier predict High/Critical severity probability of {prob:.2%}.{kev_note}"
    )

    return {
        "cve_id": req.cve_id,
        "priority_level": priority_level,
        "high_critical_probability": round(prob, 4),
        "is_high_or_critical_predicted": bool(prob >= 0.5 or req.is_kev),
        "is_kev": req.is_kev,
        "parsed_vector": parsed,
        "model_name": "vulnerability_priority_xgb",
        "model_version": version,
        "top_contributing_features": active_feats,
        "predicted_at": datetime.now(timezone.utc).isoformat(),
        "explanation": explanation,
        "recommended_action": action_map[priority_level],
    }


@app.get("/forecast/volume")
def forecast_volume(horizon: int = Query(default=4, ge=1, le=8, description="Number of weeks to forecast")) -> dict[str, Any]:
    try:
        registry.ensure_loaded()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    with registry._lock:
        version = registry.active_version
        bundle = registry.volume_forecaster_bundle
        vol_meta = registry.metadata.get("models", {}).get("volume_forecaster", {})

    model = bundle["model"]
    feature_cols = bundle["features"]
    history_tail = bundle["history_tail"]

    counts = [float(r["count"]) for r in history_tail]
    last_week = pd.to_datetime(history_tail[-1]["week"]).to_pydatetime()

    historical_recent = [
        {
            "week_start": pd.to_datetime(r["week"]).date().isoformat(),
            "kev_count": int(round(float(r["count"]))),
        }
        for r in history_tail
    ]

    forecasts = []
    rolling_counts = list(counts)
    current_week = last_week

    for _ in range(horizon):
        current_week = current_week + timedelta(days=7)
        lag_1 = rolling_counts[-1]
        lag_2 = rolling_counts[-2] if len(rolling_counts) >= 2 else lag_1
        lag_4 = rolling_counts[-4] if len(rolling_counts) >= 4 else lag_1
        last_4 = rolling_counts[-4:]
        r_mean_4 = float(np.mean(last_4))
        r_std_4 = float(np.std(last_4, ddof=1)) if len(last_4) > 1 else 0.0
        iso_week = int(current_week.isocalendar().week)

        x_row = pd.DataFrame(
            [
                {
                    "lag_1": lag_1,
                    "lag_2": lag_2,
                    "lag_4": lag_4,
                    "rolling_mean_4": r_mean_4,
                    "rolling_std_4": r_std_4,
                    "month": current_week.month,
                    "week_of_year": iso_week,
                }
            ],
            columns=feature_cols,
        )
        pred = max(0.0, float(model.predict(x_row)[0]))
        rolling_counts.append(pred)
        forecasts.append(
            {
                "week_start": current_week.date().isoformat(),
                "predicted_kev_count": round(pred, 2),
            }
        )

    return {
        "model_name": vol_meta.get("model_name", "kev_weekly_volume_forecaster"),
        "algorithm": vol_meta.get("algorithm"),
        "model_version": version,
        "horizon_weeks": horizon,
        "historical_recent_weeks": historical_recent,
        "forecasts": forecasts,
        "validation_metrics": vol_meta.get("metrics", {}),
        "scope_note": vol_meta.get(
            "scope_note",
            "Forecasts weekly CISA KEV disclosure cadence based on multi-year historical cadence; does not predict zero-day attack dates.",
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/retrain")
def retrain(req: RetrainRequest | None = None) -> dict[str, Any]:
    req = req or RetrainRequest()
    target_version = req.version or _next_auto_version()
    if not VERSION_PATTERN.match(target_version):
        raise HTTPException(
            status_code=422,
            detail="Invalid version format. Use 1-32 alphanumeric, underscore, or hyphen characters.",
        )

    if not _retrain_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Model retraining is already in progress.")

    try:
        if req.fetch_fresh:
            try:
                fetch_datasets.main()
            except Exception as exc:
                raise HTTPException(status_code=502, detail=f"Dataset refresh failed: {exc}") from exc

        metadata = train_all(version=target_version)
        registry.load_active()
        return {
            "status": "retrained",
            "model_version": metadata["model_version"],
            "trained_at": metadata["trained_at"],
            "models": metadata["models"],
        }
    finally:
        _retrain_lock.release()
