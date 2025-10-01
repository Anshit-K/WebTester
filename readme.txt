WebTester.py - HTTP Client Implementation
================================

This program implements a simple HTTP client that can:
- Test HTTP and HTTPS URLs
- Detect HTTP/2 support
- Extract and display cookies
- Handle redirects
- Detect password-protected pages

Usage:
------
python3 WebTester.py <url>

Example:
--------
python3 WebTester.py www.uvic.ca
python3 WebTester.py google.ca
python3 WebTester.py docs.engr.uvic.ca/docs

Requirements:
------------
- Python 3.6 or higher
- No additional packages required (uses only Python standard library)

Features:
---------
1. Supports both HTTP and HTTPS
2. Follows redirects (up to 5 hops)
3. Extracts cookies with their attributes
4. Detects HTTP/2 support
5. Identifies password-protected pages
6. Proper error handling for invalid URLs

Output Format:
-------------
website: <hostname>
1. Supports http2: yes/no
2. List of Cookies:
   cookie name: <name>, [expires time: <time>,] [domain name: <domain>]
3. Password-protected: yes/no
