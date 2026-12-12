import { useState } from "react";
import { Check, Eye, EyeOff, Lock, X } from "lucide-react";
import {
  evaluatePasswordPolicy,
  getClipboardInputProps,
  MIN_PASSWORD_LENGTH,
} from "../utils/passwordPolicy";

export function PasswordField({
  id,
  label,
  value,
  onChange,
  placeholder = "••••••••••••",
  autoComplete = "current-password",
  required = true,
  minLength,
  disabled = false,
  disableClipboard = false,
}) {
  const [visible, setVisible] = useState(false);
  const clipboardProps = getClipboardInputProps(disableClipboard);

  return (
    <div>
      {label && (
        <label
          htmlFor={id}
          className="mb-1.5 block text-sm font-medium text-slate-700"
        >
          {label}
        </label>
      )}
      <div className="relative">
        <Lock className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
        <input
          id={id}
          type={visible ? "text" : "password"}
          required={required}
          minLength={minLength}
          autoComplete={autoComplete}
          disabled={disabled}
          value={value}
          onChange={onChange}
          placeholder={placeholder}
          {...clipboardProps}
          className="w-full rounded-lg border border-slate-300 py-2.5 pr-10 pl-9 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none disabled:bg-slate-50"
        />
        <button
          type="button"
          onClick={() => setVisible((prev) => !prev)}
          aria-label={visible ? "Hide password" : "Show password"}
          title={visible ? "Hide password" : "Show password"}
          className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
        >
          {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
        </button>
      </div>
    </div>
  );
}

export function PasswordStrengthMeter({ password, username = "", email = "" }) {
  const evaluation = evaluatePasswordPolicy(password, { username, email });

  if (!password) {
    return (
      <p className="mt-1.5 text-xs text-slate-500">
        Minimum {MIN_PASSWORD_LENGTH} characters with uppercase, lowercase, digit, and special character.
      </p>
    );
  }

  const badgeClass =
    evaluation.level === "Strong"
      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
      : evaluation.level === "Medium"
      ? "bg-amber-50 text-amber-700 border-amber-200"
      : "bg-red-50 text-red-700 border-red-200";

  const barColors = [
    evaluation.score >= 1
      ? evaluation.level === "Strong"
        ? "bg-emerald-500"
        : evaluation.level === "Medium"
        ? "bg-amber-500"
        : "bg-red-500"
      : "bg-slate-200",
    evaluation.score >= 2
      ? evaluation.level === "Strong"
        ? "bg-emerald-500"
        : "bg-amber-500"
      : "bg-slate-200",
    evaluation.score >= 3 ? "bg-emerald-500" : "bg-slate-200",
  ];

  const rules = [
    { ok: evaluation.checks.minLength, label: `At least ${MIN_PASSWORD_LENGTH} characters` },
    { ok: evaluation.checks.hasUpper, label: "Uppercase letter (A-Z)" },
    { ok: evaluation.checks.hasLower, label: "Lowercase letter (a-z)" },
    { ok: evaluation.checks.hasDigit, label: "Number (0-9)" },
    { ok: evaluation.checks.hasSpecial, label: "Special character (!@#$...)" },
    { ok: evaluation.checks.notCommon && evaluation.checks.noPersonalInfo, label: "Not common or tied to username/email" },
  ];

  return (
    <div className="mt-2.5 space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-slate-600">Password strength</span>
        <span className={`rounded-full border px-2 py-0.5 font-semibold ${badgeClass}`}>
          {evaluation.level}
        </span>
      </div>
      <div className="grid grid-cols-3 gap-1.5" aria-hidden="true">
        {barColors.map((cls, idx) => (
          <div key={idx} className={`h-1.5 rounded-full transition-colors ${cls}`} />
        ))}
      </div>
      <ul className="grid grid-cols-1 gap-1 pt-0.5 text-xs sm:grid-cols-2">
        {rules.map((rule) => (
          <li
            key={rule.label}
            className={`flex items-center gap-1.5 ${
              rule.ok ? "text-emerald-700" : "text-slate-500"
            }`}
          >
            {rule.ok ? (
              <Check className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
            ) : (
              <X className="h-3.5 w-3.5 shrink-0 text-slate-400" />
            )}
            <span>{rule.label}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
