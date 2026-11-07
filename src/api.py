"""FastAPI wrapper for Hybrid NIDS.

Provides a simple HTTP API to load the detector (lazy or eager) and run
predictions on incoming flow data.
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import List, Dict, Any
import uvicorn

from .hybrid_detector import HybridNIDS

app = FastAPI(title="Hybrid NIDS API", version="0.1.0")

# Initialize detector – eager loading for production. Set load_models=False for lazy.
_detector = HybridNIDS(load_models=True)

class FlowRecord(BaseModel):
    """A single flow record – keys must match the model feature names.
    Additional keys are ignored after validation.
    """
    data: Dict[str, Any] = Field(..., description="Feature name to value mapping")

class PredictResponse(BaseModel):
    probability: float = Field(..., description="Probability of attack (class 1)")
    label: int = Field(..., description="Predicted label (0=benign, 1=attack)")

@app.post("/detect", response_model=PredictResponse)
def detect(flow: FlowRecord):
    try:
        # Prepare features using the detector's utility
        features = detector.prepare_features(flow.data)
        prob = detector._positive_class_probability(detector.rf_model, features)[0]
        label = int(prob >= 0.5)  # simple threshold; can be made configurable
        return PredictResponse(probability=prob, label=label)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@app.get("/health")
def health_check():
    return {"status": "ok"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)

