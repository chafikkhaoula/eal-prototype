import { apiGet } from "./api";
import { getStoredSession, type SessionUser } from "./session";

const SELECTED_PATIENT = "eal_selected_patient";

export async function loadPatientScope(): Promise<SessionUser | null> {
  const session = getStoredSession();
  if (!session) return null;
  try {
    const { user } = await apiGet<{ user: SessionUser }>("/auth/me");
    if (getStoredSession()?.token !== session.token) return null;
    return user.actorId === session.user.actorId ? user : null;
  } catch {
    if (getStoredSession()?.token !== session.token) return null;
    return session.user;
  }
}

export function rememberPatient(patient: string): void {
  try { window.sessionStorage.setItem(SELECTED_PATIENT, patient); }
  catch { /* The current form still has the ID. */ }
}

export function preferredPatient(patients: string[]): string {
  try {
    const remembered = window.sessionStorage.getItem(SELECTED_PATIENT);
    if (remembered && patients.includes(remembered)) return remembered;
  } catch { /* Use the first patient in scope below. */ }
  return patients[0] ?? "";
}
