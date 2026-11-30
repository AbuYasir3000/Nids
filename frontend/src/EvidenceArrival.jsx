import "./EvidenceArrival.css";

export default function EvidenceArrival({ identity, direction = "selection" }) {
  if (identity == null) return null;
  return <span key={identity} className="analyst-evidence-arrival" data-direction={direction} aria-hidden="true" />;
}
