# MP2.2 Security Audit Evidence

**Auditing Team:** CLB

**Team Members:** Colin Hart, Liam Beebe, Brianna Miller

**Team Audited:** Secure Notes

## Screenshot Evidence

1. **00_Repository_Clone.webp** - Shows the Secure Notes GitHub repository being successfully cloned onto the local computer.
2. **00_Server_Setup.webp** - Shows the setup script completing and the application running at http://localhost:8000.
3. **01_SR4_Unauthenticated_401.webp** - An anonymous visitor attempts to access /notes and receives 401 Unauthorized.
4. **02_SR5_User1_Dashboard.webp** - User1 is logged in and can only see notes #1 and #2.
5. **03_SR5_Cross_User_403.webp** - User1 attempts to view note #3, owned by user2, and receives 403 Forbidden.
6. **04_SR6_Standard_User_Admin_403.webp** - User1 attempts to access /admin and receives 403 Forbidden.
7. **05_SR6_Admin_Authorized_Access.webp** - The administrator successfully accesses the dashboard. Notes #3 and #4 are confirmed to belong to user2.
8. **06_SR7_Logout_Replay_401.webp** - The original administrator session ID is reused after logout and returns 401 Unauthorized. The cookie value is obscured.
9. **07_Login_Rate_Limiting.webp** - Shows the invalid login message after repeated failed login attempts. No lockout or CAPTCHA was observed. The screenshot alone does not confirm the number of attempts or timing.
10. **08_Resource_Enumeration_404.webp** - User1 attempts to access nonexistent note #9999 and receives 404 Not Found. Compared with screenshot 03, this shows that the application reveals whether a note exists.
11. **09_CSRF_Missing_Token_400.webp** - An attempt to create a note without a CSRF token returns 400 Bad Request. A separate post-refresh check was not documented.
12. **10_SR5_Unauthorized_Edit_403.webp** - User1 attempts to edit user2's note #3 using a CSRF token and receives 403 Forbidden.
13. **11_SR5_Unauthorized_Delete_403.webp** - User1 attempts to delete user2's note #3 using a CSRF token and receives 403 Forbidden.
14. **12_SR5_Note_Integrity_Verified.webp** - User2 successfully accesses note #3 and confirms that its original title and body are unchanged.
15. **13_SR6_Admin_Delete_403.webp** - User2 attempts to delete note #1 using an administrator-only function and receives 403 Forbidden.
16. **14_SR6_Session_Revocation_403.webp** - User2 attempts to use the administrator session revocation function and receives 403 Forbidden.
17. **15_SR4_Anonymous_GET_401.webp** - While logged out, requests to /notes, /notes/1, /admin and /api/me all return 401 Unauthorized. Only the tested GET routes were verified, not the remaining POST or invalid-token cases.
18. **16_SR2_HttpOnly_SameSite_HiddenSessionID.png** - Shows HttpOnly is enabled, SameSite is set to strict and Session ID is not visible in URL. This indicates that SR-2 was successfully implemented.
19. **17_SR3_New_SessionID.png** - Shows a new session ID was generated and previous session ID was not reused which indicates that SR-3 was successfully implemented.
