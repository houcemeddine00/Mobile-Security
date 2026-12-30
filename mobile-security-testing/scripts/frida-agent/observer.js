// Passive observer. Every hook reports metadata and then calls the original implementation
// with unchanged arguments. Values of preferences, logs and keys never leave the device.
import Java from "frida-java-bridge";

const seen = new Set();
function report(kind, data) {
  const id = kind + JSON.stringify(data);
  if (seen.has(id) || seen.size > 5000) return;
  seen.add(id);
  send({ kind, data });
}

function hook(area, name, install) {
  try {
    install();
    send({ kind: "hooked", data: { area, name } });
  } catch (error) {
    send({ kind: "hook-failed", data: { area, name, error: String(error).slice(0, 200) } });
  }
}

const SECRET = /\beyJ[\w-]{8,}\.[\w-]{8,}\.|\bbearer\s+[\w.~+\/=-]{12,}|\b(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id)\b["']?\s*[=:]\s*\S{4,}/i;

function storage() {
  hook("storage", "SharedPreferences.putString", () => {
    const Editor = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
    Editor.putString.implementation = function (key, value) {
      report("preference", { key: String(key), length: value === null ? 0 : value.length });
      return this.putString(key, value);
    };
  });
  hook("storage", "FileOutputStream", () => {
    const Stream = Java.use("java.io.FileOutputStream");
    const open = Stream.$init.overload("java.io.File", "boolean");
    open.implementation = function (file, append) {
      report("file-write", { path: file.getAbsolutePath() });
      return open.call(this, file, append);
    };
  });
}

function crypto() {
  hook("crypto", "Cipher.getInstance", () => {
    const Cipher = Java.use("javax.crypto.Cipher");
    const get = Cipher.getInstance.overload("java.lang.String");
    get.implementation = function (name) {
      report("cipher", { algorithm: String(name) });
      return get.call(this, name);
    };
  });
  hook("crypto", "MessageDigest.getInstance", () => {
    const Digest = Java.use("java.security.MessageDigest");
    const get = Digest.getInstance.overload("java.lang.String");
    get.implementation = function (name) {
      report("digest", { algorithm: String(name) });
      return get.call(this, name);
    };
  });
}

function tls() {
  hook("tls", "SSLContext.init", () => {
    const Context = Java.use("javax.net.ssl.SSLContext");
    Context.init.implementation = function (keys, trust, random) {
      const names = trust === null ? [] : Array.from(trust, (manager) => manager.$className);
      report("trust-managers", { classes: names });
      return this.init(keys, trust, random);
    };
  });
  hook("tls", "HttpsURLConnection.setHostnameVerifier", () => {
    const Https = Java.use("javax.net.ssl.HttpsURLConnection");
    Https.setHostnameVerifier.implementation = function (verifier) {
      report("hostname-verifier", { class: verifier === null ? "null" : verifier.$className });
      return this.setHostnameVerifier(verifier);
    };
  });
  // Absence is normal (no OkHttp, or renamed by R8), so it is not reported as a failure.
  try {
    const Pinner = Java.use("okhttp3.CertificatePinner$Builder");
    Pinner.add.implementation = function (pattern, pins) {
      report("certificate-pin", { pattern: String(pattern) });
      return this.add(pattern, pins);
    };
  } catch (_) {
    send({ kind: "note", data: { text: "okhttp3.CertificatePinner is not present under its original name" } });
  }
}

function network() {
  hook("network", "NetworkSecurityPolicy", () => {
    const policy = Java.use("android.security.NetworkSecurityPolicy").getInstance();
    report("cleartext-policy", { permitted: policy.isCleartextTrafficPermitted() });
  });
  hook("network", "URL.openConnection", () => {
    const Url = Java.use("java.net.URL");
    const open = Url.openConnection.overload();
    open.implementation = function () {
      report("connection", { scheme: this.getProtocol(), host: this.getHost() });
      return open.call(this);
    };
  });
}

function webview() {
  hook("webview", "WebView", () => {
    const WebView = Java.use("android.webkit.WebView");
    const load = WebView.loadUrl.overload("java.lang.String");
    load.implementation = function (url) {
      const match = /^([a-z][\w+.-]*):(?:\/\/([^\/?#]*))?/i.exec(String(url));
      const settings = this.getSettings();
      report("webview-load", {
        scheme: match ? match[1] : "?", host: match && match[2] ? match[2].split("@").pop() : "",
        javascript: settings.getJavaScriptEnabled(), file_access: settings.getAllowFileAccess(),
        universal_file_access: settings.getAllowUniversalAccessFromFileURLs(),
        mixed_content: settings.getMixedContentMode(),
      });
      return load.call(this, url);
    };
    WebView.addJavascriptInterface.implementation = function (object, name) {
      report("webview-interface", { name: String(name), class: object.$className });
      return this.addJavascriptInterface(object, name);
    };
    WebView.setWebContentsDebuggingEnabled.implementation = function (enabled) {
      report("webview-debugging", { enabled: Boolean(enabled) });
      return this.setWebContentsDebuggingEnabled(enabled);
    };
  });
}

function logs() {
  hook("logs", "Log.println_native", () => {
    const Log = Java.use("android.util.Log");
    Log.println_native.implementation = function (buffer, priority, tag, message) {
      if (SECRET.test(String(message))) {
        report("sensitive-log", { tag: String(tag), priority, length: String(message).length });
      }
      return this.println_native(buffer, priority, tag, message);
    };
  });
}

function application() {
  hook("debug", "ApplicationInfo", () => {
    const app = Java.use("android.app.ActivityThread").currentApplication();
    if (app === null) throw new Error("application is not created yet");
    report("application", {
      debuggable: (app.getApplicationInfo().flags.value & 2) !== 0,
      debugger_attached: Java.use("android.os.Debug").isDebuggerConnected(),
    });
  });
}

rpc.exports = {
  start(options) {
    if (!Java.available) return { java: false };
    const groups = { storage, crypto, tls, webview, logs };
    Java.performNow(() => {
      for (const [name, install] of Object.entries(groups)) if (options[name] !== false) install();
    });
    // perform() waits for the application class loader, which exists only after resume.
    Java.perform(() => {
      if (options.network !== false) network();
      setTimeout(() => Java.perform(application), 3000);
    });
    return { java: true, android: Java.androidVersion };
  },
};
