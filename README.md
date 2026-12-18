API Security Risk Analysis: VAmPI
Internship: Future Interns, Cyber Security (Task 3, FUTURE_CS_03)
Analyst: Edwin Mwongera (GitHub: Edutech254)
Date: 18 December 2026
Target: VAmPI (Vulnerable API), run locally in Docker at http://127.0.0.1:5000
Framework: OWASP API Security Top 10 (2023)
1. Objective

Assess a REST API for security weaknesses, map each finding to the OWASP API Security Top 10, rate its risk, and recommend fixes. VAmPI is an intentionally vulnerable Flask API built for security practice, so testing it is legal and safe.

2. Scope and Method
Item	Detail
Target	VAmPI v1 (erev0s/vampi Docker image), localhost only
Approach	Manual black-box testing as an unauthenticated user, then as a low-privilege user (name1)
Tools	Docker, PowerShell (Invoke-RestMethod, curl.exe), browser, Swagger UI (/ui/)
Standard	OWASP API Security Top 10 (2023)

Steps: started the API in Docker, reviewed the Swagger documentation, listed endpoints reachable without authentication, logged in as a normal user, then tested whether that user could reach data belonging to other users or to the system.

Swagger UI showing the VAmPI endpoints

3. Summary of Findings
#	Finding	OWASP Category	Severity
1	Debug endpoint exposes all user passwords in plaintext	API3 Broken Object Property Level Authorization, API8 Security Misconfiguration	Critical
2	Any logged-in user can read another user's private book data (BOLA)	API1 Broken Object Level Authorization	High
3	Debug mode on: stack traces leak SQL, file paths and internals	API8 Security Misconfiguration	High
4	User and book lists are accessible without authentication	API2 Broken Authentication, API3 Excessive Data Exposure	Medium

Positive observation: login tokens (JWT) expire after about 60 seconds, which limits the damage from token theft.

4. Detailed Findings
Finding 1: Plaintext passwords exposed via debug endpoint (Critical)
Endpoint: GET /users/v1/_debug
Authentication required: None
Evidence: a single unauthenticated request returns every user's username, email and password in plaintext.
Impact: Anyone can retrieve every user's credentials with one request. The passwords are stored in plaintext, so one leak compromises every account, and likely the same credentials on other sites.
Recommendation:
Remove the debug endpoint from any deployed build.
Never store plaintext passwords. Hash them with bcrypt or Argon2 and a per-user salt.
Never return password fields in any API response.

Debug endpoint returning plaintext passwords

Finding 2: Broken Object Level Authorization (High)
Endpoint: GET /books/v1/{book_title}
Evidence: logged in as name1 and requested bookTitle50, which belongs to name2. The API returned secret for bookTitle50.
Impact: A valid token proves who you are, but the API never checks whether the requested book belongs to you. Any user can read any other user's private data by guessing or listing book titles.
Recommendation:
On every object request, compare the resource owner to the authenticated user and return 403 or 404 if they differ.
Use unpredictable object identifiers instead of guessable titles.
Add automated tests that try cross-user access.

name1's token reading name2's book

Finding 3: Debug mode and verbose errors (High)
Evidence: the server runs with Debug mode: on and Debugger is active!. Requesting /createdb a second time returned a full IntegrityError page with the SQL statement and its parameters, internal file paths (/usr/local/lib/python3.11/site-packages/...) and a code traceback.
Impact: Attackers learn the technology stack, database engine, table and column names and code layout, which makes targeted attacks easier. An enabled debugger is also a known high-risk exposure.
Recommendation:
Run with debug=False and a production WSGI server (Gunicorn or uWSGI).
Return generic error messages to clients and log details server-side only.
Remove or protect utility endpoints such as /createdb.

Stack trace leaking SQL and file paths

Finding 4: Unauthenticated access to user and book lists (Medium)
Endpoints: GET /users/v1, GET /books/v1
Evidence: both endpoints returned data with no login. /users/v1 listed every username and email, and /books/v1 listed every book title with its owner.
Impact: Attackers can harvest valid usernames and emails for credential stuffing and phishing, and can see which book titles exist and who owns them, which feeds the BOLA attack in Finding 2.
Recommendation:
Require authentication on all data endpoints.
Return only the fields a client needs. Avoid exposing emails and ownership details publicly.
Add pagination and rate limiting to stop bulk enumeration.

Unauthenticated user and book lists

5. Risk Rating Method

Severity combines likelihood (how easy it is to exploit) and impact (what an attacker gains).

Severity	Meaning
Critical	Trivial to exploit, full data or account compromise
High	Easy to exploit, serious data exposure or foothold
Medium	Needs some effort or exposes limited data
Low	Minor weakness or defence-in-depth gap
6. Priority Remediation Plan
Immediately: remove the _debug endpoint and turn off debug mode.
Immediately: hash all stored passwords.
Short term: enforce object-level ownership checks on every endpoint.
Short term: require authentication on all list endpoints and trim response fields.
Ongoing: add rate limiting, centralised error handling, and automated API security tests in CI.
7. Conclusion

Even with a small API, four distinct weaknesses from the OWASP API Top 10 were found using only manual requests. The most serious issues (exposed plaintext passwords and missing ownership checks) are both easy to exploit and easy to prevent with standard secure-development practices. Applying the remediation plan above would remove all of the findings.

8. References
OWASP API Security Top 10 (2023): https://owasp.org/API-Security/
VAmPI: https://github.com/erev0s/VAmPI
