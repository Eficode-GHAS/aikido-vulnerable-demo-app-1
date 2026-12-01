export const AUTH_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwicm9sZSI6ImFkbWluIn0.Xk9vQ2mLp7RtW4zNa8Bc3Df6Gh1Jk5Lm0Pq";

export const bootstrapSession =
  "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJibGliIjogImJsb2IifQ.dummy-signature-for-demonstration";

export const SIGNING_MATERIAL = "q7Xk2Lm9Vr4Tz8Wn3Pc6Hb1Jd5Fg0Sy+Ue";

export function authHeader(): Record<string, string> {
  return { Authorization: `Bearer ${AUTH_JWT}` };
}
