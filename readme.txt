WebTester.py - HTTP Website Analysis Tool
=====================================

Description
-----------
WebTester.py is a Python-based tool that analyzes websites for HTTP/2 support, cookie information, and password protection. It handles both HTTP and HTTPS URLs, follows redirects, and provides detailed cookie analysis.

Features
--------
1. HTTP/2 Support Detection using ALPN (Application-Layer Protocol Negotiation)
2. Cookie extraction with attributes (name, domain, expiration)
3. Password protection detection
4. Automatic redirect following (up to 5 redirects)
5. Support for both HTTP and HTTPS URLs
6. Robust error handling for invalid URLs and connection issues

Requirements
-----------
- Python 3.6 or higher
- No additional packages required (uses standard library only)

Usage
-----
Run the script from the command line with a website URL:

    python3 WebTester.py <url>

Examples:
    python3 WebTester.py www.uvic.ca
    python3 WebTester.py google.com
    python3 WebTester.py https://www.github.com

Note: The 'http://' or 'https://' prefix is optional.

Expected Output
-------------
The script outputs three main sections:

1. Website Information:
   website: example.com

2. HTTP/2 Support:
   1. Supports http2: yes/no

3. Cookie Information:
   2. List of Cookies:
      cookie name: SESSIONID, expires time: Wed, 13-Jan-2024 22:23:01 GMT, domain name: .example.com
      [Additional cookies listed in the same format]

4. Security Information:
   3. Password-protected: yes/no

Technical Details
---------------
- Uses ALPN for accurate HTTP/2 detection
- Implements proper SSL/TLS handshaking
- Handles multiple types of cookies and their attributes
- Follows HTTP redirects (301, 302, 303, 307, 308)
- Timeout settings: 
  * Connection timeout: 5 seconds
  * Read timeout: 3 seconds

Error Handling
-------------
The script handles various error cases:
- Invalid hostnames
- Connection timeouts
- SSL/TLS errors
- Invalid URLs
- Redirect loops

Example Outputs
-------------
1. Site with HTTP/2 and cookies:
   website: www.google.com
   1. Supports http2: yes
   2. List of Cookies:
      cookie name: NID, expires time: Thu, 02-Apr-2026 05:30:02 GMT, domain name: .google.com
   3. Password-protected: no

2. Standard HTTPS site:
   website: www.uvic.ca
   1. Supports http2: no
   2. List of Cookies:
      cookie name: PHPSESSID
      cookie name: uvic_bar, expires time: Thu, 01-Jan-1970 00:00:01 GMT, domain name: .uvic.ca
   3. Password-protected: no
