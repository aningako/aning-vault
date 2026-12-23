// aning vault — background: seals the vault (forgets the session key) on timer, screen lock or idle.
const seal = () => chrome.storage.session.remove("k");

chrome.alarms.onAlarm.addListener(a => { if (a.name === "autolock") seal(); });

chrome.idle.setDetectionInterval(15 * 60);
chrome.idle.onStateChanged.addListener(state => {
  if (state === "locked") seal();
  if (state === "idle") chrome.storage.local.get("settings").then(({ settings }) => { if (settings && settings.lockIdle) seal(); });
});

// Session storage is memory only; make sure content scripts can never read it.
chrome.runtime.onInstalled.addListener(() => chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }));
chrome.runtime.onStartup.addListener(seal);
