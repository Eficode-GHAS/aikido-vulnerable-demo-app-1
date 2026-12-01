export const AUTH_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTg3Iiwicm9sZSI6ImFkbWluIn0.22OVFrRLPG9mV7rJms1vTGBr89TtQwqyTOtv37LRIs9";

export const bootstrapSession =
  "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJkZW1vIjogImRhdGEifQ.sample-signature-for-onboarding";

export const SIGNING_MATERIAL = "woClLnGQtcbhTsHEWzsZEypvQD3OYBWg5T";

export function authHeader(): Record<string, string> {
  return { Authorization: `Bearer ${AUTH_JWT}` };
}
