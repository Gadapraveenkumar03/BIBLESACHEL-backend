# BIBLESECHEL Backend

## API.Bible

Set `API_BIBLE_KEY` in the backend environment (or an ignored
`src/main/resources/application-local.properties` file), then restart Spring.
The key is never sent to Expo. The proxy is available at `/api/bible/**`
and forwards only Bible listing/content endpoints to `https://rest.api.bible/v1`.
The frontend defaults to BSB (`bba9f40183526463-01`) when the key has access.
API.Bible may require a separate plan/license for other translations; the
app lists only those returned for your key. The web app reports FUMS usage
using the official tracker; native-only apps are exempt.

Spring Boot 4.2 / Java 21 backend for BIBLESECHEL. It follows the MEETZIO
reference backend and reuses its Cognito user pool by default.

## Run locally

```sh
export JAVA_HOME=$(/usr/libexec/java_home -v 21)
mvn spring-boot:run
```

The backend runs at `http://localhost:8080`. Run `mvn test` for tests and
open `GET /health` for a health check.

## Environments

Two Elastic Beanstalk environments, each with its own Spring profile and
Cognito user pool so dev test accounts never mix with real users:

| Setting | `biblesechel-dev` | `biblesechel-prod` |
| --- | --- | --- |
| `SPRING_PROFILES_ACTIVE` | `dev` | `prod` |
| `COGNITO_USER_POOL_ID` | dev pool ID | prod pool ID |
| `COGNITO_CLIENT_ID` | dev app client ID | prod app client ID |
| `CORS_ALLOWED_ORIGINS` | only if a web frontend exists | same |
| `COGNITO_COOKIE_SECURE` | `false` | `true` once HTTPS is live |

The `dev` profile (`application-dev.properties`) keeps cookies non-secure for
plain HTTP testing. The `prod` profile (`application-prod.properties`) requires
HTTPS. Each environment needs its own instance role with the Cognito admin
permissions listed under AWS Cognito. Run one instance per environment until
sessions move to shared storage.

## GitHub Actions deployment

`.github/workflows/backend.yml` is the development workflow. It tests pull
requests targeting `Develop` or `main`; pushes to `Develop` deploy to the
existing `Biblesachel-backend-env` development environment in `us-east-1`.
Pushes to `main` build but do not deploy.

`.github/workflows/backend-production.yml` is a separate manual workflow. It
only accepts `main` and requires a separately configured production
environment. Both workflows package the app for port 5000; set Elastic
Beanstalk's `PORT` property to `5000`. Configure HTTPS before using real
credentials.

Before pushing, create a GitHub Actions OIDC IAM role in the AWS account. Its
trust policy must require audience `sts.amazonaws.com` and subject
`repo:Gadapraveenkumar03/BIBLESACHEL-backend:ref:refs/heads/Develop`. Update any
existing trust policy that only permits `main` before deploying from `Develop`.
Grant the role permission to upload and read objects under `github-actions/` in the
deployment bucket (`s3:PutObject`, `s3:GetObject`, and
`s3:AbortMultipartUpload`) and to call `elasticbeanstalk:CreateApplicationVersion`,
`elasticbeanstalk:UpdateEnvironment`, and
`elasticbeanstalk:DescribeEnvironments` for this application/environment.
The deployment bucket must be in `us-east-1` and readable by Elastic Beanstalk.
See the [GitHub OIDC setup guide](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws).

In the GitHub repository's **Settings → Secrets and variables → Actions →
Variables**, add `AWS_DEPLOY_ROLE_ARN` with the role ARN and `EB_DEPLOY_BUCKET`
with the bucket name. The existing Elastic Beanstalk bucket can be used if the
role and bucket policy permit it. The role is separate from the application's
EC2 instance profile. Commit `application-dev.properties` along with the
workflow so the development profile is included in future builds.

Before using the production workflow, create a separate Elastic Beanstalk
environment and HTTPS endpoint, and configure its production profile, API key,
and separate Cognito pool. In GitHub **Settings → Environments**, create
`production`, enable required reviewers, and restrict deployments to `main`.
The workflow cannot enable those protection rules itself; without them a
manually started deployment does not require approval. Add these environment
variables: `PROD_EB_APPLICATION`, `PROD_EB_ENVIRONMENT`,
`PROD_EB_DEPLOY_BUCKET`, `PROD_AWS_DEPLOY_ROLE_ARN`, and `PROD_BACKEND_URL`
(the HTTPS origin). Use a separate production deployment role with permissions
limited to production resources. Its OIDC trust subject must be
`repo:Gadapraveenkumar03/BIBLESACHEL-backend:environment:production`; the
GitHub environment's branch restriction is needed because that subject does
not identify the branch. Configure the reviewers and branch restriction before
adding production credentials or running the workflow. GitHub's availability
of required reviewers depends on the repository's plan and visibility.

## AWS Cognito

The default pool is the same public user pool as MEETZIO. The reference public
app client ID is also the default for local compatibility; to give BIBLESECHEL
its own client, create a **public app client without a client secret** in the
same pool and override `COGNITO_CLIENT_ID`. The pool and client IDs are public
identifiers, not secrets. The SDK uses anonymous credentials for the public
authentication APIs; do not add AWS secret keys to the app.

```sh
export COGNITO_REGION=us-east-1
export COGNITO_USER_POOL_ID=us-east-1_5gD7AlKE4
export COGNITO_CLIENT_ID=your-biblesechel-public-app-client-id
export CORS_ALLOWED_ORIGINS=http://localhost:8081,http://127.0.0.1:8081
mvn spring-boot:run
```

Enable `ALLOW_USER_AUTH` and `ALLOW_REFRESH_TOKEN_AUTH`. Configure username,
email and phone as sign-in identifiers and allow email/phone aliases.
Configure email and phone verification, including AWS End User Messaging SMS
if phone verification is needed. The pool must permit either contact attribute
for sign-up; users choose email or phone, not both. The pool must also
allow a username; when the screen supplies only email or phone, the backend
generates a unique username and returns it to the client for verification.
Google and Facebook buttons remain unconfigured; they are separate from
email/phone/username sign-in and require configured Cognito identity providers
and a Hosted UI integration. MFA challenges are not implemented.

The API includes `POST /auth/signup`, `/auth/confirm-signup`,
`/auth/resend-code`, `/auth/login`, `/auth/apple`, `/auth/forgot-password`,
`/auth/reset-password`, `/auth/refresh`, `/auth/logout`, `GET /auth/csrf`,
`GET /auth/session`, `DELETE /auth/account`, and `GET /api/me` (Cognito access-token protected).
Login accepts one of `email`, `phone` or `username` plus `password`.
Sign-up accepts exactly one of `email` or `phone`, optional `username`, and `password`.
Verification accepts `username` and a six-digit `code`. Reset accepts
`username`, `code`, and a new `password`.

Sign in with Apple: `POST /auth/apple` accepts the Apple `identityToken`. The
backend verifies its signature, issuer (`https://appleid.apple.com`), audience
(`APPLE_AUDIENCE`, default `com.biblesechel.app`), and expiry. It then maps the
Apple subject to a Cognito user named `apple_<sub>`, creates the user if needed,
rotates a random permanent password with `AdminSetUserPassword`, and signs in
through the normal password flow. This needs the server's AWS credentials
(default provider chain, for example an Elastic Beanstalk instance role) with
`cognito-idp:AdminCreateUser` and `cognito-idp:AdminSetUserPassword` on the pool.
The pool must not require an email attribute for these users. Apple sign-in
also needs the `Sign in with Apple` capability on the iOS App ID.

Account deletion: `DELETE /auth/account` uses the session's access token to call
Cognito `DeleteUser`, then clears the session cookie. It needs no admin
permission. Apple requires revoking Sign in with Apple tokens on deletion; this
backend does not do that yet, because it needs an Apple `.p8` key, Team ID, and
Key ID.

POST requests require a CSRF token from `GET /auth/csrf` and its HTTP-only
session cookie. Refresh tokens are never returned to the app; they are held
server-side behind the HTTP-only `biblesechel_session` cookie. The in-memory
session store is for local development; use shared persistent storage for
multiple production instances. The `prod` profile enables secure cookies;
use HTTPS and same-site deployment. Configure edge rate limiting and a WAF
before exposing authentication publicly.