export function patientLabel(id: string) {
  return id.startsWith("eal-demo-patient-") ? "Patient · " + id.slice(-6).toUpperCase() : id;
}

export function dateLabel(value: string) {
  const at = new Date(value);
  return Number.isNaN(at.getTime()) ? "—" : new Intl.DateTimeFormat("en-GB", {
    day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
  }).format(at);
}

export function returnWorkspace(value: string | null) {
  return value === "/access" || value === "/consent" ? value : null;
}
