export interface RedactionResult {
  text: string;
  redactedCount: number;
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
