export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;

const COMMON_WEAK_PASSWORDS = new Set([
  "123456789012",
  "1234567890123",
  "password1234",
  "password123!",
  "password1234!",
  "qwerty123456",
  "qwertyuiop12",
  "admin123456!",
  "welcome1234!",
  "letmein1234!",
  "trustvault123!",
  "trustvault2026!",
  "changeme123!",
  "iloveyou123!",
  "aaaaaaaaaaaa",
  "abc123456789",
]);

function extractDisallowedTokens({ username = "", email = "" } = {}) {
  const tokens = [];
  const addParts = (raw) => {
    const cleaned = (raw || "").trim().toLowerCase();
    if (!cleaned) return;
    if (cleaned.length >= 4) {
      tokens.push(cleaned);
    }
    cleaned.split(/[^a-z0-9]+/).forEach((part) => {
      if (part.length >= 4) {
        tokens.push(part);
      }
    });
  };

  addParts(username);
  if (email && email.includes("@")) {
    addParts(email.split("@", 1)[0]);
  }
  return Array.from(new Set(tokens));
}

export function evaluatePasswordPolicy(password = "", context = {}) {
  const value = typeof password === "string" ? password : "";
  const lower = value.toLowerCase();

  const checks = {
    minLength: value.length >= MIN_PASSWORD_LENGTH,
    maxLength: value.length <= MAX_PASSWORD_LENGTH,
    hasUpper: /[A-Z]/.test(value),
    hasLower: /[a-z]/.test(value),
    hasDigit: /[0-9]/.test(value),
    hasSpecial: /[^A-Za-z0-9\s]/.test(value),
    notCommon: !COMMON_WEAK_PASSWORDS.has(lower),
    noPersonalInfo: !extractDisallowedTokens(context).some((token) =>
      lower.includes(token)
    ),
  };

  const errors = [];
  if (!checks.minLength) {
    errors.push(`Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`);
  }
  if (!checks.maxLength) {
    errors.push(`Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`);
  }
  if (!checks.hasUpper) {
    errors.push("Password must contain at least one uppercase letter.");
  }
  if (!checks.hasLower) {
    errors.push("Password must contain at least one lowercase letter.");
  }
  if (!checks.hasDigit) {
    errors.push("Password must contain at least one digit.");
  }
  if (!checks.hasSpecial) {
    errors.push("Password must contain at least one special character.");
  }
  if (!checks.notCommon) {
    errors.push("Password is too common. Choose a more unique password.");
  }
  if (!checks.noPersonalInfo) {
    errors.push("Password must not contain your username or email address.");
  }

  let level = "Weak";
  let score = 0;

  if (value.length > 0) {
    const classCount = [
      checks.hasUpper,
      checks.hasLower,
      checks.hasDigit,
      checks.hasSpecial,
    ].filter(Boolean).length;

    if (
      errors.length === 0 &&
      (value.length >= 16 || classCount === 4)
    ) {
      level = "Strong";
      score = 3;
    } else if (
      value.length >= MIN_PASSWORD_LENGTH &&
      classCount >= 3 &&
      checks.notCommon &&
      checks.noPersonalInfo
    ) {
      level = "Medium";
      score = 2;
    } else {
      level = "Weak";
      score = 1;
    }
  }

  return {
    valid: errors.length === 0,
    level,
    score,
    errors,
    checks,
  };
}

export function preventClipboardAction(event) {
  event?.preventDefault?.();
}

export function getClipboardInputProps(disableClipboard = false) {
  if (!disableClipboard) {
    return {};
  }
  return {
    onCopy: preventClipboardAction,
    onCut: preventClipboardAction,
    onPaste: preventClipboardAction,
  };
}
