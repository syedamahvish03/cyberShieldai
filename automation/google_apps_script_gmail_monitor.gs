/**
 * CyberShield AI - free Gmail monitor scheduler (Google Apps Script)
 *
 * This script calls the existing CyberShield AI monitor endpoint.
 * It does NOT read Gmail, change OAuth, or modify the Django app/database.
 *
 * Setup:
 * 1. Create a standalone project at https://script.google.com/
 * 2. Paste this file into Code.gs and save.
 * 3. Project Settings -> Script properties -> Add:
 *      GMAIL_MONITOR_SECRET = (the existing GitHub secret value)
 * 4. Run installCyberShieldTrigger once and approve the external-request permission.
 * 5. Run testCyberShieldMonitor once and inspect Executions.
 *
 * Do not put the secret in this source file or share it in chat.
 */

const CYBERSHIELD_MONITOR_URL =
  'https://cybershieldai-p7u7.onrender.com/internal/gmail/monitor/';

function installCyberShieldTrigger() {
  // Avoid duplicate triggers for this handler.
  ScriptApp.getProjectTriggers().forEach(function (trigger) {
    if (trigger.getHandlerFunction() === 'runCyberShieldMonitor') {
      ScriptApp.deleteTrigger(trigger);
    }
  });

  ScriptApp.newTrigger('runCyberShieldMonitor')
    .timeBased()
    .everyMinutes(15)
    .create();
}

function testCyberShieldMonitor() {
  runCyberShieldMonitor();
}

function runCyberShieldMonitor() {
  const lock = LockService.getScriptLock();
  if (!lock.tryLock(1000)) {
    console.log('Skipped: a previous monitor request is still running.');
    return;
  }

  try {
    const secret = PropertiesService.getScriptProperties()
      .getProperty('GMAIL_MONITOR_SECRET');

    if (!secret) {
      throw new Error('Missing Script Property: GMAIL_MONITOR_SECRET');
    }

    const response = UrlFetchApp.fetch(CYBERSHIELD_MONITOR_URL, {
      method: 'post',
      headers: { Authorization: 'Bearer ' + secret },
      muteHttpExceptions: true,
      followRedirects: false,
      timeoutSeconds: 300
    });

    const status = response.getResponseCode();
    const body = response.getContentText();

    if (status < 200 || status >= 300) {
      throw new Error('CyberShield monitor HTTP status: ' + status);
    }

    let result;
    try {
      result = JSON.parse(body);
    } catch (error) {
      throw new Error('Monitor returned a non-JSON response (HTTP ' + status + ').');
    }

    // The endpoint may return HTTP 200 even when the scan itself reports errors.
    if (Number(result.errors || 0) > 0) {
      throw new Error(
        'Monitor completed with reported errors=' + Number(result.errors) +
        ', accounts_checked=' + Number(result.accounts_checked || 0) +
        ', emails_scanned=' + Number(result.emails_scanned || 0) +
        '. Check Render application logs.'
      );
    }

    console.log(JSON.stringify({
      status: result.status || 'completed',
      accounts_checked: Number(result.accounts_checked || 0),
      emails_scanned: Number(result.emails_scanned || 0),
      threats_found: Number(result.threats_found || 0),
      errors: Number(result.errors || 0)
    }));
  } finally {
    lock.releaseLock();
  }
}
