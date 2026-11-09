// Never let a developer's real credentials or mode leak into the suite.
for (const key of [
  'ONEPASSWORD_REGION',
  'ONEPASSWORD_EVENTS_TOKEN',
  'ONEPASSWORD_CLIENT_ID',
  'ONEPASSWORD_CLIENT_SECRET',
  'ONEPASSWORD_ACCOUNT_ID',
  'ONEPASSWORD_TOOL_TIERS',
  'AUTH_MODE',
  'CONDUIT_S2S_SECRET',
]) {
  delete process.env[key];
}
