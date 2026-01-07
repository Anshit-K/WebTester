WebTester.py
===========

A simple HTTP client that tests websites for HTTP/2 support, cookies, and password protection.

Requirements
-----------
- Python 3.6+
- No additional packages required

Usage
-----
python3 WebTester.py <url>

Example:
    python3 WebTester.py www.uvic.ca

Output Format
------------
website: <hostname>
1. Supports http2: yes/no
2. List of Cookies:
   cookie name: <name>, [expires time: <time>,] [domain name: <domain>]
3. Password-protected: yes/no

