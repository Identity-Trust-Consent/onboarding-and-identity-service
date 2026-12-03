# Guardian consent setup

The `parent_guardian` table must exist in the onboarding database. Minor registration records the guardian and creates a disabled Keycloak user and an `INACTIVE` identity user. An email directs the guardian to the application. After signing in with an account whose email matches the guardian record, open **Parent / guardian consent requests** from the profile menu. This opens the Identity OS page on port 3000. The application sends a one-time code to that mailbox; the guardian then reviews the notice with their saved details and declares their authority. Once the consent service confirms acceptance, the identity record and Keycloak account are activated.

Set the following environment variables before starting the services:

- `CONSENT_NOTICE_TEMPLATE_CODE`: published registration notice template code, in the onboarding service. Use the same template code configured for Catalogue registration.
- `GUARDIAN_CONSENT_SERVICE_SECRET`: the same independently generated secret of at least 32 characters in both onboarding and consent management. Keep it private. It authorizes the onboarding service to record mailbox verification with the consent service. Do not expose the consent service over an untrusted network without TLS.
- `MAIL_HOST` and `MAIL_PORT`: SMTP server for onboarding; defaults are `localhost` and `1025` for Mailpit.
- `IDENTITY_OS_PUBLIC_URL`, `IDENTITY_OS_APPLICATION_ID`, and `identity.os.integration-url` on the application if the default local URLs or application ID differ.

Restart onboarding, consent management and the application after deploying the changes and setting their environment. The shared secret is not generated or persisted by the application. A published notice template with processing activities is required.

Mailbox access and a declaration are recorded; they do not independently establish legal guardianship or the person's real-world identity. OTP challenges and open notice capabilities are held in onboarding process memory for the current session. A restart or switching instances requires requesting a new code and opening a new notice. Email delivery is attempted after registration commits; failures are logged and are not currently retried automatically.

For the local session handoff, open both applications using the same hostname: `http://localhost:9091` and `http://localhost:3000`. The port 3000 server relays the existing application session to port 9091 without exposing the Identity OS access token to browser code. If the application is hosted at a different internal address, set `GUARDIAN_APP_INTERNAL_URL` for Catalogue; set `NEXT_PUBLIC_GUARDIAN_APP_URL` for its return link. Different public hostnames need a shared authentication or session design; browser host-only cookies are not shared across unrelated hostnames.
