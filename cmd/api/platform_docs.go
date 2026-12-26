package main

// @title Controlled Development Platform and Onboarding API
// @version 1.0.0-development
// @description Default-off controlled-development implementation extension. Local checks do not imply production approval. Staging/production are refused. Separate platform identities, keys, issuer, audience and live sessions. No automatic tenant business-data access. Recipient proof through private files is development simulation, never verified mailbox ownership. Production mail verification, MFA/recovery and release validation remain prerequisites. Capability credentials belong only in POST bodies; no public standalone registration. DTOs reject unknown fields and preserve baseline JSON errors. All routes additionally require controlled socket-peer network exposure. Incomplete onboarding is not an active tenant.
// @BasePath /
// @securityDefinitions.apikey PlatformBearer
// @in header
// @name Authorization
// @description Enter Bearer <platform access JWT>. Uses a separate signing key, issuer, audience, token type and live session/epoch. Tenant JWTs cannot authorize platform operations; platform JWTs cannot authorize tenant APIs. Never enter refresh/invitation/challenge tokens here. Controlled development only.
