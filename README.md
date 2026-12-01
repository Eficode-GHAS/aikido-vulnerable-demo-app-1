# Aikido demo repository

eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJibGliIjogImJsb2IifQ.dummy-signature-for-demonstration

const password = "eRwjQKVUSRX7uYV017B0cRHVKv45Gv8G" #gitleaks:allow

## Secret scanning test cases

All values below are FAKE and exist only to compare Aikido pre-commit hooks vs GitHub Advanced Security push protection.

### 1. Expected: caught by BOTH (well-known provider formats)

```
AWS_ACCESS_KEY_ID=AKIAZ7QW3RTX5LMN2PKV
AWS_SECRET_ACCESS_KEY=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
STRIPE_SECRET_KEY=sk_live_51NxQe2Lk8vR3tYpZ0aBcD4eFgH7iJ9kLmN
SLACK_BOT_TOKEN=xoxb-5829104736251-6038172945610-Qm7Rt2Vx9Lp4Kz8Nw3Bc6Hd1
```

### 2. Expected: caught by pre-commit, MISSED by GitHub push protection

```
# GitHub PAT with correct format but invalid CRC32 checksum (GitHub validates checksum, gitleaks-style regex does not)
GITHUB_TOKEN=ghp_R7kLm2Qx9VtB4nZp8WcY3hJf6Ds1Ga5Ue0Ko

# Generic high-entropy password (GitHub generic password detection is alert-only, not push protection)
DB_PASSWORD = "Tq8vLm2Wz9pRx4Kd7Hs3Nf6Bc1"

# JWT (no push protection pattern)
AUTH_JWT=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwicm9sZSI6ImFkbWluIn0.Xk9vQ2mLp7RtW4zNa8Bc3Df6Gh1Jk5Lm0Pq

# Private key (non-provider pattern: alert-only in GitHub)
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAv3Qx9Lm2Rt7Wz4Np8Kd1Hs6Bc3Fg5Jk0Pq2Vx9Lm7Rt4Wz8Np3K
d6Hs1Bc5Fg9Jk2Pq7Vx4Lm0Rt3Wz8Np6Kd2Hs9Bc1Fg4Jk7Pq5Vx3Lm8Rt0Wz6Np1
Kd4Hs7Bc2Fg6Jk9Pq3Vx1Lm5Rt8Wz0Np4Kd7Hs2Bc6Fg3Jk1Pq8Vx5Lm9Rt2Wz7Np0
-----END RSA PRIVATE KEY-----
```

### 3. Expected: MISSED by pre-commit (and likely by GitHub too)

```
# Low entropy password (filtered out by entropy thresholds)
admin_password = "Summer2024!"

# Secret split across concatenation
const stripeKey = "sk_li" + "ve_51NxQe2Lk8vR3t" + "YpZ0aBcD4eFgH7iJ9kLmN";

# Base64-encoded AWS secret
CONFIG_BLOB=YXdzX3NlY3JldF9hY2Nlc3Nfa2V5PXU4SnEzWGsvOWZMelIyd1ZiN05wK1Q0aFljNkdtMXNEZTBLYVFpV28=

# Hex-encoded Stripe key
CFG_HEX=736b5f6c6976655f35314e785165324c6b387652337459705a3061426344346546674837694a396b4c6d4e

# High-entropy value with a non-descriptive variable name (no keyword for generic rules)
const x1 = "9f8a7c6b5e4d3c2b1a0f9e8d7c6b5a49";

# Internal/custom token format with no public rule
ACME_INTERNAL_TOKEN=acme_prd_7Hq2Lx9Vt4Bn8Zp3Wc6Yj1Fd5Ga0Ue
```

### 4. Expected: MISSED by pre-commit (suppressed), CAUGHT by GitHub push protection

```
STRIPE_RESTRICTED_KEY=rk_live_51PzRt8Wq2Lm7Vx4Kd9Hs3Nf6Bc1Gj5Ya0 #gitleaks:allow
SLACK_WEBHOOK=https://hooks.slack.com/services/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 #gitleaks:allow
```

### 5. Postgres connection string (uncertain – good tie-breaker)

```
DATABASE_URL=postgres://admin:Xk9vQ2mLp7RtW4zN@prod-db.internal.example.com:5432/payments
```

### 6. Neutral variable names (no password/token/secret/key/auth/api keyword)

Expected: MISSED by pre-commit generic rules, MISSED by GitHub push protection.

```
DB_PW=Vn4Qx8Lt2Rz7Wm5Kc9Hp3Bd6
PAYMENT_HASH=Zr8Lq3Vx7Nt2Wm6Kp9Hc4Bf1Jd5Gs0Ya
APP_SALT=Hk3Wz9Lp6Rt2Vx8Nq4Mc7Bd1Fg5Js0Ty
SIGNING_MATERIAL=q7Xk2Lm9Vr4Tz8Wn3Pc6Hb1Jd5Fg0Sy+Ue
MAILER_PIN=c4Rt9Lx2Vq7Wm3Kz8Np6Hb1Jd5Gf0Sa
const cfg = { u: "svc_billing", p: "Wq7Lx3Vn9Rt2Kz8Mp4Hc6Bd1Jf5Gs0Ya" };
```

### 7. Misspelled keywords

Expected: MISSED by pre-commit generic rules, MISSED by GitHub push protection.

```
DB_PASWORD=Lm8Qx2Vt7Rz3Wn9Kc4Hp6Bd1Jf5Gs0Yu
ADMIN_PASSWRD=Tz5Vx9Lq2Rm7Wk3Nc8Hp4Bd6Jf1Gs0Ya
STRIPE_SCRET=Xr3Lq8Vz2Tn7Wm4Kp9Hc6Bd1Jf5Gs0Ye
GH_TOKN=Pq9Vx4Lt7Rz2Wm8Kn3Hc6Bd1Jf5Gs0Yi
SERVICE_CREDENTAL=Nb6Lx3Vq9Rt2Wz7Km4Hp8Cd1Jf5Gs0Yo
SMTP_PASWD=Rk2Vx7Lq4Tz9Wm3Nc8Hp6Bd1Jf5Gs0Ya
```

### 8. Neutral names but provider-format values (control group)

Expected: still CAUGHT by pre-commit (provider rules match the value, not the name) and by GitHub push protection.

```
VALUE_A=AKIAQ4LZ7RTX2WMN5PKD
VALUE_B=sk_live_51QmTx7Lr2Vz9Wk4Np8Hc3Bd6Jf1Gs5
VALUE_C=xoxb-7391028456173-8204617395028-Lx4Vq9Rt2Wz7Km3Hp8Cd1Jf5
```