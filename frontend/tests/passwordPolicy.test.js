import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  evaluatePasswordPolicy,
  getClipboardInputProps,
  preventClipboardAction,
} from "../src/utils/passwordPolicy.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcRoot = path.resolve(__dirname, "../src");

test("evaluatePasswordPolicy classifies Weak and Medium incomplete passwords", () => {
  const shortPw = evaluatePasswordPolicy("Short1!");
  assert.equal(shortPw.valid, false);
  assert.equal(shortPw.level, "Weak");

  const missingSpecial = evaluatePasswordPolicy("ValidLength123");
  assert.equal(missingSpecial.valid, false);
  assert.equal(missingSpecial.level, "Medium");
  assert.equal(missingSpecial.checks.hasSpecial, false);
});

test("evaluatePasswordPolicy rejects common passwords and username/email matches", () => {
  const commonPw = evaluatePasswordPolicy("TrustVault2026!");
  assert.equal(commonPw.valid, false);
  assert.equal(commonPw.checks.notCommon, false);

  const personalPw = evaluatePasswordPolicy("AliceVault#2026!", {
    username: "alice_vault",
    email: "alice@example.com",
  });
  assert.equal(personalPw.valid, false);
  assert.equal(personalPw.checks.noPersonalInfo, false);
});

test("evaluatePasswordPolicy classifies compliant 12+ char passwords as Strong", () => {
  const strong = evaluatePasswordPolicy("C0mpl3x#VaultKey!", {
    username: "bob_dev",
    email: "bob@example.com",
  });
  assert.equal(strong.valid, true);
  assert.equal(strong.level, "Strong");
  assert.deepEqual(strong.errors, []);
});

test("getClipboardInputProps blocks Copy, Cut, and Paste only when disabled", () => {
  const enabledProps = getClipboardInputProps(false);
  assert.deepEqual(enabledProps, {});
  assert.equal(enabledProps.onCopy, undefined);
  assert.equal(enabledProps.onCut, undefined);
  assert.equal(enabledProps.onPaste, undefined);

  const restrictedProps = getClipboardInputProps(true);
  assert.equal(restrictedProps.onCopy, preventClipboardAction);
  assert.equal(restrictedProps.onCut, preventClipboardAction);
  assert.equal(restrictedProps.onPaste, preventClipboardAction);
  assert.equal(restrictedProps.onKeyDown, undefined);

  for (const handlerName of ["onCopy", "onCut", "onPaste"]) {
    let prevented = false;
    restrictedProps[handlerName]({
      preventDefault() {
        prevented = true;
      },
    });
    assert.equal(prevented, true, `${handlerName} must call preventDefault()`);
  }
});

test("Confirm Password fields disable clipboard actions while main password fields preserve them", () => {
  const registerSource = fs.readFileSync(
    path.join(srcRoot, "pages/RegisterPage.jsx"),
    "utf8"
  );
  const resetSource = fs.readFileSync(
    path.join(srcRoot, "pages/ResetPasswordPage.jsx"),
    "utf8"
  );
  const loginSource = fs.readFileSync(
    path.join(srcRoot, "pages/LoginPage.jsx"),
    "utf8"
  );
  const passwordFieldSource = fs.readFileSync(
    path.join(srcRoot, "components/PasswordField.jsx"),
    "utf8"
  );

  // Extract each <PasswordField ... /> block to verify per-field clipboard settings.
  const extractFieldBlock = (source, fieldId) => {
    const marker = `id="${fieldId}"`;
    const start = source.lastIndexOf("<PasswordField", source.indexOf(marker));
    const end = source.indexOf("/>", source.indexOf(marker));
    assert.notEqual(start, -1, `Expected <PasswordField id="${fieldId}" />`);
    assert.notEqual(end, -1, `Expected closing /> for ${fieldId}`);
    return source.slice(start, end + 2);
  };

  assert.equal(extractFieldBlock(registerSource, "reg-password").includes("disableClipboard"), false);
  assert.equal(extractFieldBlock(registerSource, "reg-confirm").includes("disableClipboard"), true);

  assert.equal(extractFieldBlock(resetSource, "reset-new-password").includes("disableClipboard"), false);
  assert.equal(extractFieldBlock(resetSource, "reset-confirm-password").includes("disableClipboard"), true);

  assert.equal(extractFieldBlock(loginSource, "login-password").includes("disableClipboard"), false);

  assert.equal(passwordFieldSource.includes("disableClipboard = false"), true);
  assert.equal(passwordFieldSource.includes("getClipboardInputProps(disableClipboard)"), true);
});
