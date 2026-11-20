import os
import logging
import shutil
import tempfile
from pathlib import Path
from uuid import uuid4
from typing import Optional, List, Dict, Any

import numpy as np
import pandas as pd
from fastapi import FastAPI, File, HTTPException, UploadFile, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from src.hybrid_detector import HybridNIDS
from src.pcap_converter import convert_pcap_to_csv, normalize_flow_columns
from src.traffic_features import (
    PORT_DIVERSITY_THRESHOLD,
    source_minute_event_table,
    target_flood_analysis,
)


PROJECT_ROOT = Path(__file__).resolve().parent
TEST_PCAPS_DIR = PROJECT_ROOT / "test_pcaps"
DATA_DIR = PROJECT_ROOT / "data"

MAX_FILE_SIZE = 20 * 1024 * 1024 * 1024
MAX_CONVERTED_FILE_SIZE = 40 * 1024 * 1024 * 1024
PREVIEW_ROWS = 500
PCAP_SUFFIXES = {".pcap", ".pcapng", ".pcap10"}

RESULTS_DIR = Path(tempfile.gettempdir()) / "sentinelai_nids_results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="NetraIDS API",
    description="Hybrid AI Network Intrusion Detection System — Random Forest, Isolation Forest & Behavioural Heuristics",
    version="2.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = None
detector_error = None

try:
    detector = HybridNIDS()
    print("NetraIDS models loaded successfully.")
except Exception as exc:
    detector_error = f"{type(exc).__name__}: {exc}"
    print(f"Model loading failed: {detector_error}")


@app.get("/")
def home():
    return {
        "name": "NetraIDS API",
        "system": "Hybrid Network Intrusion Detection System",
        "status": "online",
        "version": "2.1.0",
        "detector_ready": detector is not None,
        "generalized_model_ready": bool(getattr(detector, "generalized_model_ready", False)),
        "max_file_size_mb": MAX_FILE_SIZE // (1024 * 1024),
        "max_rows_per_analysis": None,
        "preview_rows": PREVIEW_ROWS,
        "detector_error": detector_error,
    }


@app.get("/health")
def health():
    return {
        "api_status": "online",
        "detector_ready": detector is not None,
        "generalized_model_ready": bool(getattr(detector, "generalized_model_ready", False)),
        "detector_error": detector_error,
    }


def _run_detection_pipeline(data_path: Path, original_filename: str, suffix: str) -> Dict[str, Any]:
    if detector is None:
        raise HTTPException(
            status_code=503,
            detail=f"Detection models unavailable: {detector_error}",
        )

    try:
        df = pd.read_csv(
            data_path,
            encoding_errors="replace",
            low_memory=False,
        )
    except Exception as exc:
        source_type = "converted flow CSV" if suffix != ".csv" else "CSV"
        raise HTTPException(
            status_code=400,
            detail=f"Could not read {source_type}: {exc}",
        ) from exc

    if df.empty:
        raise HTTPException(
            status_code=400,
            detail="The file contains no flow records.",
        )

    df = normalize_flow_columns(
        df,
        detector.feature_columns,
        convert_time_units=suffix in PCAP_SUFFIXES,
    )
    missing_features = [
        feature for feature in detector.feature_columns if feature not in df.columns
    ]
    if missing_features:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Input is missing {len(missing_features)} required model "
                f"features: {', '.join(missing_features[:8])}. Provide a "
                "CIC-IDS-compatible flow CSV or PCAP."
            ),
        )

    # Preserve labels separately; never pass them as prediction targets or features
    label_column = next(
        (
            col for col in df.columns
            if str(col).strip().lower() == "label"
        ),
        None,
    )

    actual_labels = None
    if label_column is not None:
        actual_labels = (
            df[label_column]
            .astype("string")
            .str.strip()
            .reset_index(drop=True)
        )

    model_features = df.drop(columns=[label_column], errors="ignore")
    predictions = detector.predict(model_features)

    if not isinstance(predictions, pd.DataFrame):
        predictions = pd.DataFrame(predictions)

    results_df = predictions.copy().reset_index(drop=True)

    if len(results_df) != len(df):
        raise RuntimeError(
            f"Expected {len(df)} predictions, got {len(results_df)}."
        )

    if "predicted_class" not in results_df.columns:
        raise RuntimeError(
            "Detector output does not contain 'predicted_class'."
        )

    predicted_labels = (
        results_df["predicted_class"]
        .astype("string")
        .str.strip()
    )

    # Optional evaluation against ground truth labels
    evaluation = None
    if actual_labels is not None:
        valid = (
            actual_labels.notna()
            & actual_labels.ne("")
            & predicted_labels.notna()
        )

        y_true = actual_labels[valid].astype(str)
        y_pred = predicted_labels[valid].astype(str)

        if len(y_true) > 0:
            classes = sorted(set(y_true) | set(y_pred))
            rf_classes = set(
                map(str, getattr(getattr(detector, "rf_model", None), "classes_", []))
            )
            actual_support = y_true.value_counts().to_dict()
            unsupported_actual = {
                str(name): int(count)
                for name, count in actual_support.items()
                if str(name) not in rf_classes
            }

            evaluation = {
                "evaluated_rows": int(len(y_true)),
                "accuracy": float(accuracy_score(y_true, y_pred)),
                "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
                "precision_macro": float(
                    precision_score(
                        y_true,
                        y_pred,
                        average="macro",
                        zero_division=0,
                    )
                ),
                "recall_macro": float(
                    recall_score(
                        y_true,
                        y_pred,
                        average="macro",
                        zero_division=0,
                    )
                ),
                "f1_macro": float(
                    f1_score(
                        y_true,
                        y_pred,
                        average="macro",
                        zero_division=0,
                    )
                ),
                "classes": classes,
                "unsupported_actual_label_counts": unsupported_actual,
                "supported_actual_rows": int(
                    sum(count for name, count in actual_support.items() if str(name) in rf_classes)
                ),
                "confusion_matrix": confusion_matrix(
                    y_true,
                    y_pred,
                    labels=classes,
                ).tolist(),
                "classification_report": classification_report(
                    y_true,
                    y_pred,
                    labels=classes,
                    output_dict=True,
                    zero_division=0,
                ),
                "note": (
                    "Strict label comparison. Actual labels absent from Random Forest training "
                    "classes are counted as unmatched, not mapped to another family."
                ),
            }

    generalization_evaluation = None
    if (
        actual_labels is not None
        and getattr(detector, "generalized_model_ready", False)
        and "is_generalized_attack" in results_df.columns
    ):
        valid_generalization = (
            actual_labels.notna()
            & actual_labels.ne("")
            & results_df["is_generalized_attack"].notna()
        )
        if valid_generalization.any():
            y_true_attack = (
                actual_labels[valid_generalization]
                .astype(str)
                .str.strip()
                .str.upper()
                .ne("BENIGN")
                .astype(int)
            )
            y_pred_attack = (
                results_df.loc[
                    valid_generalization, "is_generalized_attack"
                ]
                .astype(bool)
                .astype(int)
            )
            generalization_evaluation = {
                "evaluated_rows": int(len(y_true_attack)),
                "accuracy": float(accuracy_score(y_true_attack, y_pred_attack)),
                "balanced_accuracy": float(
                    balanced_accuracy_score(y_true_attack, y_pred_attack)
                ),
                "precision_attack": float(
                    precision_score(y_true_attack, y_pred_attack, zero_division=0)
                ),
                "recall_attack": float(
                    recall_score(y_true_attack, y_pred_attack, zero_division=0)
                ),
                "f1_attack": float(
                    f1_score(y_true_attack, y_pred_attack, zero_division=0)
                ),
                "confusion_matrix": confusion_matrix(
                    y_true_attack, y_pred_attack, labels=[0, 1]
                ).tolist(),
                "note": "Binary BENIGN-versus-ATTACK evaluation for generalized classifier.",
            }

    if actual_labels is not None:
        results_df["actual_class_for_evaluation"] = actual_labels

    class_counts = {
        str(name): int(count)
        for name, count in predicted_labels.value_counts().items()
    }

    imputed_rows = 0
    imputed_feature_cells = 0
    if "imputed_feature_count" in results_df.columns:
        imputation_counts = pd.to_numeric(
            results_df["imputed_feature_count"], errors="coerce"
        ).fillna(0)
        imputed_rows = int(imputation_counts.gt(0).sum())
        imputed_feature_cells = int(imputation_counts.sum())

    anomaly_count = 0
    if "is_anomaly" in results_df.columns:
        anomaly_count = int(
            results_df["is_anomaly"]
            .fillna(False)
            .astype(bool)
            .sum()
        )

    logger.info(
        "Analysis complete: rows=%d predicted_classes=%s anomalies=%d",
        len(df),
        class_counts,
        anomaly_count,
    )

    model_generalized_attack_count = 0
    if "is_model_generalized_attack" in results_df.columns:
        model_generalized_attack_count = int(
            results_df["is_model_generalized_attack"]
            .fillna(False)
            .astype(bool)
            .sum()
        )
    elif "is_generalized_attack" in results_df.columns:
        model_generalized_attack_count = int(
            results_df["is_generalized_attack"]
            .fillna(False)
            .astype(bool)
            .sum()
        )

    source_burst_alert_count = 0
    if "is_source_burst_alert" in results_df.columns:
        source_burst_alert_count = int(
            results_df["is_source_burst_alert"]
            .fillna(False)
            .astype(bool)
            .sum()
        )

    known_attack_flags = predicted_labels.str.upper().ne("BENIGN").fillna(False)
    any_flow_flag = known_attack_flags.copy()
    for flag_column in ("is_generalized_attack", "is_anomaly"):
        if flag_column in results_df.columns:
            any_flow_flag |= (
                results_df[flag_column].fillna(False).astype(bool)
            )
    flagged_flow_count = int(any_flow_flag.sum())
    high_rate_multiport_flow_count = int(
        results_df.get(
            "is_high_rate_multiport_activity",
            pd.Series(False, index=results_df.index),
        )
        .fillna(False)
        .astype(bool)
        .sum()
    )
    source_burst_flow_count = source_burst_alert_count

    behavioral_events = source_minute_event_table(
        df,
        results_df.get(
            "unique_destination_ports_per_source_minute",
            pd.Series(1, index=df.index),
        ).to_numpy(),
        results_df.get(
            "unique_destination_ips_per_source_minute",
            pd.Series(1, index=df.index),
        ).to_numpy(),
        getattr(detector, "source_burst_threshold", None),
    )

    source_burst_event_count = int(
        behavioral_events.get(
            "source_burst_rule", pd.Series(dtype=bool)
        ).sum()
    ) if not behavioral_events.empty else 0
    high_rate_multiport_event_count = int(
        behavioral_events.get(
            "high_rate_multiport_rule", pd.Series(dtype=bool)
        ).sum()
    ) if not behavioral_events.empty else 0
    behavioral_alerts = behavioral_events.to_dict(orient="records") if not behavioral_events.empty else []

    target_flood_flags, target_flood_events = target_flood_analysis(df)
    target_flood_flow_count = int(target_flood_flags.sum())
    target_flood_alerts = target_flood_events.to_dict(orient="records") if not target_flood_events.empty else []

    behavioral_findings = {
        "classification": (
            "Source-minute behavioral signals observed"
            if behavioral_alerts
            else (
                "Flood of unanswered flows to one target observed"
                if target_flood_flow_count
                else "No source-minute behavioral signals observed"
            )
        ),
        "target_flood_flow_count": target_flood_flow_count,
        "target_flood_events": target_flood_alerts,
        "source_burst_event_count": source_burst_event_count,
        "source_burst_flow_count": source_burst_flow_count,
        "high_rate_multiport_event_count": high_rate_multiport_event_count,
        "high_rate_multiport_flow_count": high_rate_multiport_flow_count,
        "destination_port_diversity_threshold": PORT_DIVERSITY_THRESHOLD,
        "source_flow_burst_threshold": getattr(
            detector, "source_burst_threshold", None
        ),
        "events": behavioral_alerts,
        "note": (
            "One event is one source-IP/minute key; flow_count reports the "
            "associated rows. Rules use source rate and destination-port diversity."
        ),
    }

    analysis_id = str(uuid4())
    results_path = RESULTS_DIR / f"{analysis_id}.csv"
    results_df.to_csv(results_path, index=False, na_rep="")

    preview_df = results_df.head(PREVIEW_ROWS).replace([np.inf, -np.inf], np.nan)
    preview_df = preview_df.astype(object)
    preview_df = preview_df.where(pd.notna(preview_df), None)

    return {
        "analysis_id": analysis_id,
        "filename": original_filename,
        "total_flows": int(len(df)),
        "anomaly_count": anomaly_count,
        "generalized_attack_count": model_generalized_attack_count,
        "model_generalized_attack_count": model_generalized_attack_count,
        "source_burst_event_count": source_burst_event_count,
        "source_burst_flow_count": source_burst_flow_count,
        "high_rate_multiport_event_count": high_rate_multiport_event_count,
        "high_rate_multiport_flow_count": high_rate_multiport_flow_count,
        "target_flood_flow_count": target_flood_flow_count,
        "flagged_flow_count": flagged_flow_count,
        "behavioral_findings": behavioral_findings,
        "counting_note": (
            "All counts are flow-level. flagged_flow_count is the union of "
            "known-class model flags, generalized model flags, and anomalies. "
            "Source-rate and port-diversity heuristics are separate and are "
            "not included. These are not deduplicated incidents."
        ),
        "class_counts": class_counts,
        "columns": list(results_df.columns),
        "results": preview_df.to_dict(orient="records"),
        "preview_rows": min(PREVIEW_ROWS, len(results_df)),
        "download_url": f"/download/{analysis_id}",
        "evaluation": evaluation,
        "generalization_evaluation": generalization_evaluation,
    }


async def _handle_uploaded_file(file: UploadFile) -> Dict[str, Any]:
    suffix = Path(file.filename or "").suffix.lower()
    if suffix != ".csv" and suffix not in PCAP_SUFFIXES:
        raise HTTPException(
            status_code=400,
            detail="Please upload a CSV or a PCAP/PCAPNG capture file.",
        )

    input_path = None
    conversion_dir = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            suffix=suffix,
            delete=False,
        ) as temp:
            input_path = Path(temp.name)
            total_bytes = 0

            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail="File is too large. Maximum size is 20 GiB.",
                    )
                temp.write(chunk)

        if total_bytes == 0:
            raise HTTPException(
                status_code=400,
                detail="The uploaded file is empty.",
            )

        data_path = input_path
        if suffix in PCAP_SUFFIXES:
            conversion_dir = Path(tempfile.mkdtemp(prefix="netra_pcap_"))
            data_path = conversion_dir / "flows.csv"
            try:
                convert_pcap_to_csv(input_path, data_path)
            except FileNotFoundError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            except TimeoutError as exc:
                raise HTTPException(status_code=408, detail=str(exc)) from exc
            except RuntimeError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

            if data_path.stat().st_size > MAX_CONVERTED_FILE_SIZE:
                raise HTTPException(
                    status_code=413,
                    detail="Converted flow data exceeds the 40 GiB processing limit.",
                )

        return _run_detection_pipeline(data_path, Path(file.filename).name, suffix)

    finally:
        if input_path is not None:
            input_path.unlink(missing_ok=True)
        if conversion_dir is not None:
            shutil.rmtree(conversion_dir, ignore_errors=True)
        await file.close()


@app.post("/analyze")
async def analyze(
    request: Request,
    file: Optional[UploadFile] = File(None),
    pcap_file: Optional[UploadFile] = File(None),
    csv_file: Optional[UploadFile] = File(None),
):
    target = file or pcap_file or csv_file
    if target is None:
        form = await request.form()
        for field in ("file", "pcap_file", "csv_file"):
            if field in form and hasattr(form[field], "filename"):
                target = form[field]
                break
    if target is None:
        raise HTTPException(status_code=400, detail="No file uploaded. Key 'file' expected.")
    return await _handle_uploaded_file(target)


@app.post("/analyze-csv")
async def analyze_csv(
    file: Optional[UploadFile] = File(None),
    csv_file: Optional[UploadFile] = File(None),
):
    target = file or csv_file
    if target is None:
        raise HTTPException(status_code=400, detail="No CSV file uploaded.")
    return await _handle_uploaded_file(target)


@app.post("/analyze-pcap")
async def analyze_pcap(
    file: Optional[UploadFile] = File(None),
    pcap_file: Optional[UploadFile] = File(None),
):
    target = file or pcap_file
    if target is None:
        raise HTTPException(status_code=400, detail="No PCAP file uploaded.")
    return await _handle_uploaded_file(target)


@app.get("/samples")
def list_samples():
    """List pre-packaged benchmark PCAPs for 1-click viva / presentation demos."""
    return [
        {
            "id": "connect_scan",
            "name": "TCP Connect PortScan",
            "filename": "connect_scan.pcap",
            "attacker_ip": "10.9.0.66",
            "attack_type": "PortScan",
            "expected_verdict": "Elevated / PortScan",
            "description": "TCP connect scan across 1,000 target ports from attacker host 10.9.0.66",
        },
        {
            "id": "syn_flood",
            "name": "Distributed SYN Flood DDoS",
            "filename": "syn_flood.pcap",
            "attacker_ip": "10.9.1.1 - 10.9.1.20",
            "attack_type": "DDoS / SYN Flood",
            "expected_verdict": "Critical Threat",
            "description": "High-volume volumetric SYN flood from 20 distributed bots exhausting socket buffers",
        },
        {
            "id": "udp_flood",
            "name": "UDP Flood DDoS",
            "filename": "udp_flood.pcap",
            "attacker_ip": "10.9.1.1 - 10.9.1.5",
            "attack_type": "UDP Flood",
            "expected_verdict": "Critical Threat",
            "description": "High-rate UDP packet flood aimed at link saturation and socket exhaustion",
        },
        {
            "id": "mixed_scan_and_benign",
            "name": "Stealth Scan in Normal Traffic",
            "filename": "mixed_scan_and_benign.pcap",
            "attacker_ip": "10.9.0.66",
            "attack_type": "PortScan & Normal Traffic",
            "expected_verdict": "Warning / Mixed",
            "description": "Normal enterprise traffic concealing an active reconnaissance scan",
        },
        {
            "id": "benign_only",
            "name": "Clean Enterprise Baseline",
            "filename": "benign_only.pcap",
            "attacker_ip": "None",
            "attack_type": "BENIGN",
            "expected_verdict": "Network Clean",
            "description": "Normal benign application traffic with zero attacks or anomalous flows",
        },
    ]


@app.post("/analyze-sample/{sample_id}")
def analyze_sample(sample_id: str):
    """Analyze one of the pre-packaged test PCAPs directly for an instant live demo."""
    sample_map = {
        "connect_scan": "connect_scan.pcap",
        "syn_flood": "syn_flood.pcap",
        "udp_flood": "udp_flood.pcap",
        "mixed_scan_and_benign": "mixed_scan_and_benign.pcap",
        "benign_only": "benign_only.pcap",
    }
    filename = sample_map.get(sample_id)
    if not filename:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown sample ID '{sample_id}'. Available: {list(sample_map.keys())}",
        )

    pcap_path = TEST_PCAPS_DIR / filename
    if not pcap_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Sample file not found on server disk: {pcap_path}",
        )

    conversion_dir = Path(tempfile.mkdtemp(prefix=f"netra_sample_{sample_id}_"))
    data_path = conversion_dir / "flows.csv"
    try:
        convert_pcap_to_csv(pcap_path, data_path)
        return _run_detection_pipeline(data_path, filename, ".pcap")
    finally:
        shutil.rmtree(conversion_dir, ignore_errors=True)


@app.get("/simulate-stream")
def simulate_stream():
    """Generates synthetic real-time telemetry flows for the live packet stream simulator."""
    import random
    import time

    base_time = time.time()
    traffic_types = [
        {"class": "BENIGN", "is_anomaly": False, "prob": 0.02, "sport": 443, "dport": random.randint(1024, 65535)},
        {"class": "BENIGN", "is_anomaly": False, "prob": 0.05, "sport": 80, "dport": random.randint(1024, 65535)},
        {"class": "BENIGN", "is_anomaly": False, "prob": 0.01, "sport": 53, "dport": random.randint(1024, 65535)},
        {"class": "DDoS", "is_anomaly": True, "prob": 0.98, "sport": random.randint(1024, 65535), "dport": 80},
        {"class": "PortScan", "is_anomaly": True, "prob": 0.91, "sport": 45120, "dport": random.randint(20, 1000)},
    ]

    flows = []
    for i in range(15):
        t = random.choices(traffic_types, weights=[60, 20, 10, 5, 5])[0]
        flows.append({
            "flow_id": f"FL-{int(base_time * 1000) % 1000000}-{i:02d}",
            "timestamp": time.strftime("%H:%M:%S", time.localtime(base_time - (15 - i) * 0.4)),
            "source_ip": f"192.168.1.{random.randint(10, 150)}" if t["class"] == "BENIGN" else "10.9.0.66",
            "destination_ip": "172.16.0.5",
            "source_port": t["sport"],
            "destination_port": t["dport"],
            "protocol": 6 if t["sport"] != 53 else 17,
            "predicted_class": t["class"],
            "is_anomaly": t["is_anomaly"],
            "attack_probability": t["prob"],
            "packets_per_sec": random.randint(120, 4800) if t["class"] != "BENIGN" else random.randint(10, 120),
            "bytes": random.randint(64, 1500),
        })

    return {
        "status": "active",
        "throughput_mbps": round(random.uniform(42.5, 128.4), 2),
        "packets_per_second": random.randint(8500, 24000),
        "active_connections": random.randint(310, 680),
        "flows": flows,
    }


@app.get("/download/{analysis_id}")
def download_results(analysis_id: str):
    try:
        safe_id = str(__import__("uuid").UUID(analysis_id))
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=400,
            detail="Invalid analysis ID.",
        )

    results_path = RESULTS_DIR / f"{safe_id}.csv"

    if not results_path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Results file not found. Please analyze the capture again.",
        )

    return FileResponse(
        path=results_path,
        media_type="text/csv",
        filename=f"netra_detection_results_{safe_id[:8]}.csv",
    )
