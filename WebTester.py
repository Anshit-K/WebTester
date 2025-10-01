#!/usr/bin/env python3
import sys
import socket
import argparse
import ssl
import re
from urllib.parse import urlparse

class WebTester:
    def __init__(self):
        self.timeout = 10
        self.buffer_size = 4096
        self.debug = False  # Set to True for debug output

    def parse_url(self, url):
        """Parse URL and determine if it's HTTP or HTTPS"""
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        parsed = urlparse(url)
        return {
            'scheme': parsed.scheme,
            'hostname': parsed.hostname,
            'port': parsed.port or (443 if parsed.scheme == 'https' else 80),
            'path': parsed.path or '/'
        }

    def create_request(self, hostname, path, method='GET'):
        """Create HTTP request with specified method"""
        return (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {hostname}\r\n"
            "Connection: close\r\n"
            "User-Agent: WebTester\r\n"
            "\r\n"
        ).encode()

    def connect_to_server(self, hostname, port, use_ssl=False):
        """Establish connection to server with optional SSL/TLS"""
        # First validate the hostname
        try:
            proper_host_name = socket.gethostbyname(hostname)
        except socket.gaierror as e:
            print(f"Error: Invalid hostname {hostname}")
            sys.exit(1)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        
        try:
            sock.connect((proper_host_name, port))
            if use_ssl:
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=hostname)
            return sock
        except (socket.error, ssl.SSLError) as e:
            print(f"Connection failed: {e}")
            sys.exit(1)

    def receive_response(self, sock):
        """Receive full HTTP response with support for different termination methods"""
        response = b""
        try:
            while True:
                chunk = sock.recv(self.buffer_size)
                if not chunk:
                    break
                response += chunk

                # Check if we have received the complete response
                if b'\r\n\r\n' in response:
                    headers, body = response.split(b'\r\n\r\n', 1)
                    headers = headers.decode('utf-8', errors='ignore')
                    
                    # Get Content-Length if present
                    match = re.search(r'Content-Length: (\d+)', headers, re.I)
                    if match:
                        content_length = int(match.group(1))
                        if len(body) >= content_length:
                            break
                    
                    # Check for chunked encoding
                    if re.search(r'Transfer-Encoding: chunked', headers, re.I):
                        if b'0\r\n\r\n' in body:
                            break
                    
                    # If neither content-length nor chunked, rely on connection close
                    
        except socket.timeout:
            print("Connection timed out while receiving response")
            sys.exit(1)
        except socket.error as e:
            print(f"Error receiving response: {e}")
            sys.exit(1)

        return response.decode('utf-8', errors='ignore')

    def analyze_response(self, response, url):
        """Analyze HTTP response"""
        if not response:
            print("No response received")
            return

        print(f"website: {url}")
        
        # Split headers and body
        try:
            headers, body = response.split('\r\n\r\n', 1)
        except ValueError:
            headers = response
            body = ""

        header_lines = headers.split('\r\n')
        headers_dict = {}
        
        # Parse headers into dictionary
        for line in header_lines[1:]:  # Skip status line
            if line:
                try:
                    name, value = line.split(':', 1)
                    headers_dict[name.strip().lower()] = value.strip()
                except ValueError:
                    continue

        # 1. Check HTTP/2 support
        supports_http2 = False
        if 'upgrade' in headers_dict:
            supports_http2 = 'h2' in headers_dict['upgrade'].lower()
        print(f"1. Supports http2: {'yes' if supports_http2 else 'no'}")

        # 2. List cookies
        print("2. List of Cookies:")
        if 'set-cookie' in headers_dict:
            cookies = headers_dict['set-cookie'].split(', ')
            for cookie in cookies:
                cookie_parts = cookie.split(';')
                cookie_name = cookie_parts[0].split('=')[0].strip()
                print(f"cookie name: {cookie_name}", end='')
                
                # Extract domain and expires if present
                domain = None
                expires = None
                for part in cookie_parts[1:]:
                    if 'domain=' in part.lower():
                        domain = part.split('=')[1].strip()
                    elif 'expires=' in part.lower():
                        expires = part.split('=', 1)[1].strip()
                
                if domain:
                    print(f", domain name: {domain}", end='')
                if expires:
                    print(f", expires time: {expires}", end='')
                print()

        # 3. Check if password protected
        status_line = header_lines[0]
        is_protected = False
        try:
            _, status_code, *_ = status_line.split()
            if status_code == "401" or 'www-authenticate' in headers_dict:
                is_protected = True
        except ValueError:
            pass
        
        print(f"3. Password-protected: {'yes' if is_protected else 'no'}")

    def parse_headers(self, headers_str):
        """Parse HTTP headers into a dictionary"""
        headers = {}
        for line in headers_str.split('\r\n')[1:]:  # Skip status line
            if not line:
                continue
            try:
                name, value = line.split(':', 1)
                name = name.strip().lower()
                value = value.strip()
                if name in headers:
                    if isinstance(headers[name], list):
                        headers[name].append(value)
                    else:
                        headers[name] = [headers[name], value]
                else:
                    headers[name] = value
            except ValueError:
                continue
        return headers

    def extract_cookies(self, headers):
        """Extract cookies from headers with their attributes"""
        cookies = []
        # Get all Set-Cookie headers
        if 'set-cookie' not in headers:
            return cookies

        # Handle both single and multiple Set-Cookie headers
        if isinstance(headers['set-cookie'], list):
            cookie_headers = headers['set-cookie']
        else:
            # Split multiple cookies if they're in one header
            cookie_headers = headers['set-cookie'].split('\n')

        for cookie_str in cookie_headers:
            cookie_parts = cookie_str.strip().split(';')
            if not cookie_parts:
                continue

            # Get cookie name from the first part
            try:
                cookie_name = cookie_parts[0].split('=')[0].strip()
            except IndexError:
                continue

            cookie = {'name': cookie_name}
            
            # Extract attributes
            for part in cookie_parts[1:]:
                part = part.strip()
                if not part:
                    continue
                
                if '=' in part:
                    key, value = part.split('=', 1)
                    key = key.strip().lower()
                    value = value.strip()
                    
                    if key == 'domain':
                        cookie['domain'] = value
                    elif key == 'expires':
                        cookie['expires'] = value
            
            cookies.append(cookie)
        return cookies

    def detect_password_protection(self, status_code, headers):
        """Detect if page requires authentication"""
        return status_code == '401' or 'www-authenticate' in headers

    def detect_http2(self, headers, status_line):
        """Check for HTTP/2 support from response"""
        # First check if we're already on HTTP/2
        if status_line.startswith('HTTP/2'):
            return True
            
        # Check for HTTP/2 upgrade availability
        if 'upgrade' in headers:
            if 'h2' in headers['upgrade'].lower() or 'h2c' in headers['upgrade'].lower():
                return True
                
        # Check Alt-Svc header for HTTP/2 advertisement
        if 'alt-svc' in headers:
            alt_svc = headers['alt-svc'].lower()
            if 'h2=' in alt_svc or 'h2c=' in alt_svc:
                return True
        
        return False

    def test_url(self, url, redirect_count=0):
        """Main method to test a URL with redirect handling"""
        if redirect_count > 5:
            print("Error: Too many redirects")
            return

        url_info = self.parse_url(url)
        use_ssl = url_info['scheme'] == 'https'
        
        # Try HEAD request first
        try:
            sock = self.connect_to_server(url_info['hostname'], url_info['port'], use_ssl)
            head_request = self.create_request(url_info['hostname'], url_info['path'], 'HEAD')
            sock.send(head_request)
            head_response = self.receive_response(sock)
            sock.close()

            # Check if HEAD request was successful and got cookies
            headers_str = head_response.split('\r\n\r\n')[0]
            headers = self.parse_headers(headers_str)
            has_cookies = 'set-cookie' in headers
            status_line = headers_str.split('\r\n')[0]
            _, status_code, *_ = status_line.split()

            # If HEAD worked and got cookies, or if it's an error response, use HEAD response
            if has_cookies or status_code.startswith('4') or status_code.startswith('5'):
                response = head_response
            else:
                # Fall back to GET request
                sock = self.connect_to_server(url_info['hostname'], url_info['port'], use_ssl)
                get_request = self.create_request(url_info['hostname'], url_info['path'], 'GET')
                sock.send(get_request)
                response = self.receive_response(sock)
                sock.close()

        except Exception as e:
            # If HEAD fails for any reason, fall back to GET
            if self.debug:
                print(f"HEAD request failed, falling back to GET: {e}")
            sock = self.connect_to_server(url_info['hostname'], url_info['port'], use_ssl)
            get_request = self.create_request(url_info['hostname'], url_info['path'], 'GET')
            sock.send(get_request)
            response = self.receive_response(sock)
            sock.close()

        # Parse response and handle redirects
        try:
            headers_str = response.split('\r\n\r\n')[0]
            status_line = headers_str.split('\r\n')[0]
            _, status_code, *_ = status_line.split()
            headers = self.parse_headers(headers_str)
            
            # Handle redirects
            if status_code in ('301', '302', '303', '307', '308'):
                if 'location' in headers:
                    new_location = headers['location']
                    if new_location.startswith('/'):
                        new_location = f"{url_info['scheme']}://{url_info['hostname']}{new_location}"
                    if self.debug:
                        print(f"Redirecting to: {new_location}")
                    return self.test_url(new_location, redirect_count + 1)
            
            # Process the final response
            cookies = self.extract_cookies(headers)
            is_protected = self.detect_password_protection(status_code, headers)
            supports_http2 = self.detect_http2(headers, status_line)

            # Output results in required format
            print(f"website: {url_info['hostname']}")
            print(f"1. Supports http2: {'yes' if supports_http2 else 'no'}")
            print("2. List of Cookies:")
            for cookie in cookies:
                output = f"cookie name: {cookie['name']}"
                if 'expires' in cookie:
                    output += f", expires time: {cookie['expires']}"
                if 'domain' in cookie:
                    output += f", domain name: {cookie['domain']}"
                print(output)
            print(f"3. Password-protected: {'yes' if is_protected else 'no'}")

        except Exception as e:
            print(f"Error processing response: {e}")
            sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description='Web Protocol Tester')
    parser.add_argument('url', help='URL to test')
    args = parser.parse_args()

    tester = WebTester()
    tester.test_url(args.url)

if __name__ == "__main__":
    main()
