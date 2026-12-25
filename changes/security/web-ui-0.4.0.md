- **`clearance web` embeds clearance-ui 0.4.0** (before: 0.3.0). It is built with `react-router-dom` 7.18.7, which has the
  fix for GHSA-x8j4-g9rr-8j87. When the core asks for a fresh sign-in before an action, the page now says why and
  goes to the sign-in only when you press Continue. No API, chart value or flag changes.
