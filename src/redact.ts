export interface RedactionResult {
  text: string;
  redactedCount: number;
}

export interface PiiRedactionOptions {
  /** Redact email addresses (default: true). */
  email?: boolean;
  /** Redact international / local phone numbers (default: true). */
  phone?: boolean;
  /** Redact street/mailing address lines (default: true). */
  address?: boolean;
  /** Redact SSN / passport / national ID style patterns (default: true). */
  nationalId?: boolean;
  /** Also redact developer secrets (API keys, private keys) (default: true). */
  secrets?: boolean;
  /** Explicit literal PII strings (e.g. from candidate PII vault) to mask deterministically. */
  explicitValues?: Record<string, string>;
  /** Additional custom regex patterns. */
  customPatterns?: Array<{ label: string; regex: RegExp }>;
}

export interface ReversiblePiiResult {
  text: string;
  tokenMap: Record<string, string>;
  redactedCount: number;
}

export interface PiiRedactor {
  redact(input: string): ReversiblePiiResult;
  restore(input: string, tokenMap: Record<string, string>): string;
}

interface SecretPattern {
  label: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    label: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    label: "GITHUB_TOKEN",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g,
  },
  {
    label: "AWS_ACCESS_KEY",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    label: "GOOGLE_API_KEY",
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
  },
  {
    label: "SLACK_TOKEN",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    label: "API_SECRET_KEY",
    regex: /\b(?:sk-ant-[A-Za-z0-9\-_]{20,}|sk-(?:proj-)?[A-Za-z0-9\-_]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{20,})\b/g,
  },
];

const PII_PATTERNS: Record<"email" | "phone" | "address" | "nationalId", SecretPattern> = {
  email: {
    label: "EMAIL",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  phone: {
    label: "PHONE",
    regex: /(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3}[\s.-]?\d{2,4}(?:[\s.-]?\d{2,4})?(?!\w)/g,
  },
  address: {
    label: "ADDRESS",
    regex: /\b\d{1,5}\s+[A-Za-z0-9.\- ]{2,40}\s(?:Street|St\.|Avenue|Ave\.|Road|Rd\.|Boulevard|Blvd\.|Drive|Dr\.|Lane|Ln\.|Way|Court|Ct\.)\b/gi,
  },
  nationalId: {
    label: "NATIONAL_ID",
    regex: /\b(?:\d{3}-\d{2}-\d{4}|[A-Z]{2}\d{7})\b/g,
  },
};

export function redactSecretsText(input: string, enabled: boolean): RedactionResult {
  if (!enabled || !input) {
    return { text: input, redactedCount: 0 };
  }

  let text = input;
  let redactedCount = 0;

  for (const { label, regex } of SECRET_PATTERNS) {
    regex.lastIndex = 0;
    text = text.replace(regex, () => {
      redactedCount++;
      return `[REDACTED:${label}]`;
    });
  }

  return { text, redactedCount };
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Creates a reversible PII redactor that replaces personal data with indexed tokens
 * (`[PII:EMAIL_1]`, `[PII:PHONE_1]`, ...) before remote LLM calls and restores them locally.
 */
export function createPiiRedactor(options: PiiRedactionOptions = {}): PiiRedactor {
  const {
    email = true,
    phone = true,
    address = true,
    nationalId = true,
    secrets = true,
    explicitValues = {},
    customPatterns = [],
  } = options;

  return {
    redact(input: string): ReversiblePiiResult {
      if (!input) return { text: input, tokenMap: {}, redactedCount: 0 };

      let text = input;
      const tokenMap: Record<string, string> = {};
      const valueToToken = new Map<string, string>();
      const counters = new Map<string, number>();
      let redactedCount = 0;

      const assignToken = (label: string, raw: string): string => {
        const existing = valueToToken.get(raw);
        if (existing) {
          redactedCount++;
          return existing;
        }
        const next = (counters.get(label) ?? 0) + 1;
        counters.set(label, next);
        const token = `[PII:${label}_${next}]`;
        valueToToken.set(raw, token);
        tokenMap[token] = raw;
        redactedCount++;
        return token;
      };

      // 1. Always redact developer secrets non-reversibly first if enabled.
      if (secrets) {
        const secretRes = redactSecretsText(text, true);
        text = secretRes.text;
        redactedCount += secretRes.redactedCount;
      }

      // 2. Redact explicit known PII literals (longest first to avoid partial overlap).
      const explicitEntries = Object.entries(explicitValues)
        .filter(([, value]) => typeof value === "string" && value.trim().length >= 3)
        .sort((a, b) => b[1].length - a[1].length);
      for (const [label, value] of explicitEntries) {
        const re = new RegExp(escapeRegExp(value), "gi");
        text = text.replace(re, (match) => assignToken(label.toUpperCase(), match));
      }

      // 3. Pattern-based PII redaction.
      const patterns: SecretPattern[] = [];
      if (email) patterns.push(PII_PATTERNS.email);
      if (address) patterns.push(PII_PATTERNS.address);
      if (nationalId) patterns.push(PII_PATTERNS.nationalId);
      if (phone) patterns.push(PII_PATTERNS.phone);
      patterns.push(...customPatterns);

      for (const { label, regex } of patterns) {
        const cloned = new RegExp(regex.source, regex.flags);
        text = text.replace(cloned, (match) => {
          // Avoid masking short date-like numbers or years as phone numbers.
          if (label === "PHONE") {
            const digits = match.replace(/\D/g, "");
            if (digits.length < 9 || digits.length > 15) return match;
          }
          return assignToken(label, match);
        });
      }

      return { text, tokenMap, redactedCount };
    },

    restore(input: string, tokenMap: Record<string, string>): string {
      if (!input) return input;
      let text = input;
      for (const [token, original] of Object.entries(tokenMap)) {
        text = text.split(token).join(original);
      }
      return text;
    },
  };
}
