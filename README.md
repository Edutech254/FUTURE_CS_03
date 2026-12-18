# API Security Risk Analysis: VAmPI

**Internship:** Future Interns, Cyber Security (Task 3, FUTURE_CS_03)
**Analyst:** Edwin Mwongera (GitHub: Edu429)
**Date:** 18 December 2026
**Target:** VAmPI (Vulnerable API), run locally in Docker at `http://127.0.0.1:5000`
**Framework:** OWASP API Security Top 10 (2023)

---

## 1. Objective

Assess a REST API for security weaknesses, map each finding to the OWASP API Security Top 10, rate its risk, and recommend fixes. VAmPI is an intentionally vulnerable Flask API built for security practice, so testing it is legal and safe.

## 2. Scope and Method

| Item | Detail |
|---|---|
| Target | VAmPI v1 (`erev0s/vampi` Docker image), localhost only |
| Approach | Manual black-box testing as an unauthenticated user, then as a low-privilege user (`name1`) |
| Tools | Docker, PowerShell (`Invoke-RestMethod`, `curl.exe`), browser, Swagger UI (`/ui/`) |
| Standard | OWASP API Security Top 10 (2023) |

**Steps:** started the API in Docker, reviewed the Swagger documentation, listed endpoints reachable without authentication, logged in as a normal user, then tested whether that user could reach data belonging to other users or to the system.

## 3. Summary of Findings

| # | Finding | OWASP Category | Severity |
|---|---|---|---|
| 1 | Debug endpoint exposes all user passwords in plaintext | API3 Broken Object Property Level Authorization, API8 Security Misconfiguration | **Critical** |
| 2 | Any logged-in user can read another user's private book data (BOLA) | API1 Broken Object Level Authorization | **High** |
| 3 | Debug mode on: stack traces leak SQL, file paths and internals | API8 Security Misconfiguration | **High** |
| 4 | User and book lists are accessible without authentication | API2 Broken Authentication, API3 Excessive Data Exposure | **Medium** |

Positive observation: login tokens (JWT) expire after about 60 seconds, which limits the damage from token theft.

## 4. Detailed Findings

### Finding 1: Plaintext passwords exposed via debug endpoint (Critical)

- **Endpoint:** `GET /users/v1/_debug`
- **Authentication required:** None
- **Evidence:**
  ```
  Invoke-RestMethod -Uri http://127.0.0.1:5000/users/v1/_debug
  users: {admin=False; email=mail1@mail.com; password=pass1; username=name1}, ...
  ```
- **Impact:** Anyone can retrieve every user's username, email and password with a single unauthenticated request. The passwords are stored in plaintext, so one leak compromises every account, and likely the same credentials on other sites.
- **Recommendation:**
  1. Remove the debug endpoint from any deployed build.
  2. Never store plaintext passwords. Hash them with bcrypt or Argon2 and a per-user salt.
  3. Never return password fields in any API response.

> Screenshot: `screenshots/finding1_debug_passwords.png`

### Finding 2: Broken Object Level Authorization (High)

- **Endpoint:** `GET /books/v1/{book_title}`
- **Evidence:** logged in as `name1` and requested `bookTitle50`, which belongs to `name2`:
  ```
  book_title  owner secret
  bookTitle50 name2 secret for bookTitle50
  ```
- **Impact:** A valid token proves who you are but the API never checks whether the requested book belongs to you. Any user can read any other user's private data by guessing or listing book titles.
- **Recommendation:**
  1. On every object request, compare the resource owner to the authenticated user (`book.user_id == token.user_id`) and return 403 or 404 if they differ.
  2. Use unpredictable object identifiers instead of guessable titles.
  3. Add automated tests that try cross-user access.

> Screenshot: `screenshots/finding2_bola.png`

### Finding 3: Debug mode and verbose errors (High)

- **Evidence:** the terminal shows `Debug mode: on` and `Debugger is active!`. Requesting `/createdb` a second time returned a full `IntegrityError` page with the SQL statement and its parameters (`INSERT INTO books (book_title, secret_content, user_id) VALUES ...`), internal file paths (`/usr/local/lib/python3.11/site-packages/...`) and a code traceback.
- **Impact:** Attackers learn the technology stack, database engine, table and column names and code layout, which makes SQL injection and other targeted attacks easier. An enabled Werkzeug debugger is also a known high-risk exposure.
- **Recommendation:**
  1. Run with `debug=False` and a production WSGI server (Gunicorn or uWSGI).
  2. Return generic error messages to clients and log details server-side only.
  3. Remove or protect utility endpoints such as `/createdb`.

> Screenshot: `screenshots/finding3_stacktrace.png`

### Finding 4: Unauthenticated access to user and book lists (Medium)

- **Endpoints:** `GET /users/v1`, `GET /books/v1`
- **Evidence:**
  ```
  curl.exe http://127.0.0.1:5000/users/v1
  users: name1 / mail1@mail.com, name2 / mail2@mail.com

  Invoke-RestMethod -Uri http://127.0.0.1:5000/books/v1
  bookTitle35 (user name1), bookTitle50 (user name2)
  ```
- **Impact:** Attackers can harvest valid usernames and emails for credential stuffing and phishing, and can see which book titles exist and who owns them, which feeds the BOLA attack in Finding 2.
- **Recommendation:**
  1. Require authentication on all data endpoints.
  2. Return only the fields a client needs. Avoid exposing emails and ownership details publicly.
  3. Add pagination and rate limiting to stop bulk enumeration.

> Screenshot: `screenshots/finding4_unauth_lists.png`

## 5. Risk Rating Method

Severity combines **likelihood** (how easy it is to exploit) and **impact** (what an attacker gains).

| Severity | Meaning |
|---|---|
| Critical | Trivial to exploit, full data or account compromise |
| High | Easy to exploit, serious data exposure or foothold |
| Medium | Needs some effort or exposes limited data |
| Low | Minor weakness or defence-in-depth gap |

## 6. Priority Remediation Plan

1. **Immediately:** remove the `_debug` endpoint and turn off debug mode.
2. **Immediately:** hash all stored passwords.
3. **Short term:** enforce object-level ownership checks on every endpoint.
4. **Short term:** require authentication on all list endpoints and trim response fields.
5. **Ongoing:** add rate limiting, centralised error handling, and automated API security tests in CI.

## 7. Conclusion

Even with a small API, four distinct weaknesses from the OWASP API Top 10 were found using only manual requests. The most serious issues (exposed plaintext passwords and missing ownership checks) are both easy to exploit and easy to prevent with standard secure-development practices. Applying the remediation plan above would remove all of the findings.

## 8. References

- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/
- VAmPI: https://github.com/erev0s/VAmPI
