export const PURPOSES = [
  ["treatment", "Treatment"],
  ["emergency", "Emergency"],
  ["care-coordination", "Care coordination"],
  ["follow-up", "Follow-up"],
  ["second-opinion", "Second opinion"],
] as const;

export function resourceLabel(resource: string) {
  if (resource === "Observation") return "Clinical measurement";
  if (resource === "DocumentReference") return "Medical document";
  return resource;
}
