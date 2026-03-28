const express = require("express");
const crypto = require("crypto");
require("dotenv").config();

const app = express();
app.use(express.json());

// Store OTP codes: { phone: { code, expiresAt } }
const otpStore = {};

// ─── Generate OTP ─────────────────────────────────────────────────────────────
function generateOTP() {
  return crypto.randomInt(100000, 999999).toString();
}

// ─── API Key Middleware ───────────────────────────────────────────────────────
function checkApiKey(req, res, next) {
  const apiKey = req.headers["x-api-key"];
  if (!apiKey || apiKey !== process.env.API_KEY) {
    return res.status(401).json({ success: false, message: "Unauthorized" });
  }
  next();
}

// ─── Send SMS via SMS Gateway app ────────────────────────────────────────────
async function sendSMS(phone, message) {
  const username = process.env.SMS_USERNAME;
  const password = process.env.SMS_PASSWORD;
  const deviceId = process.env.SMS_DEVICE_ID;

  const credentials = Buffer.from(username + ":" + password).toString("base64");

  const body = JSON.stringify({
    message: message,
    phoneNumbers: [phone],
    deviceId: deviceId,
  });

  const response = await fetch("https://api.sms-gate.app/3rdparty/v1/message", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": "Basic " + credentials,
    },
    body: body,
  });

  if (!response.ok) {
    const error = await response.text();
    throw new Error("SMS Gateway error: " + error);
  }

  return await response.json();
}

// ─── POST /send-otp ───────────────────────────────────────────────────────────
app.post("/send-otp", checkApiKey, async (req, res) => {
  const { phone } = req.body;

  if (!phone) {
    return res.status(400).json({ success: false, message: "Phone number is required" });
  }

  const otp = generateOTP();
  const expiresAt = Date.now() + 10 * 60 * 1000; // 10 minutes

  // Save OTP
  otpStore[phone] = { code: otp, expiresAt };

  const message = "Your ChatterApp verification code is: " + otp + ". Expires in 10 minutes. Do not share this code.";

  try {
    await sendSMS(phone, message);
    console.log("✅ OTP SMS sent to " + phone);
    res.json({ success: true, message: "Verification code sent to your phone!" });
  } catch (err) {
    console.error("❌ Failed to send SMS:", err.message);
    res.status(500).json({ success: false, message: "Failed to send SMS. Please try again." });
  }
});

// ─── POST /verify-otp ─────────────────────────────────────────────────────────
app.post("/verify-otp", checkApiKey, (req, res) => {
  const { phone, code } = req.body;

  if (!phone || !code) {
    return res.status(400).json({ success: false, message: "Phone and code are required" });
  }

  const record = otpStore[phone];

  if (!record) {
    return res.status(400).json({ success: false, message: "No code found for this number. Please request a new one." });
  }

  if (Date.now() > record.expiresAt) {
    delete otpStore[phone];
    return res.status(400).json({ success: false, message: "Code has expired. Please request a new one." });
  }

  if (record.code !== code) {
    return res.status(400).json({ success: false, message: "Incorrect code. Please try again." });
  }

  // OTP valid — delete so it can't be reused
  delete otpStore[phone];
  console.log("✅ Phone verified: " + phone);
  res.json({ success: true, message: "Phone number verified successfully! ✅" });
});

// ─── Health Check ─────────────────────────────────────────────────────────────
app.get("/ping", (req, res) => {
  res.json({ status: "alive", message: "ChatterApp SMS OTP Server is running! 🤖" });
});

// ─── Start Server ─────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log("🚀 ChatterApp SMS OTP Server running on port " + PORT);
});
