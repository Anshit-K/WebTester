#!/usr/bin/env python3
import sys
import socket
import ssl
from urllib.parse import urlparse

class WebTester:
    def __init__(self):
        self.timeout = 5
        self.buffer_size = 4096
        self.read_timeout = 3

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

    def create_request(self, hostname, path):
        """Create HTTP request"""
        return (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {hostname}\r\n"
            "Connection: Keep-Alive\r\n"
            "User-Agent: WebTester\r\n"
            "\r\n"
        ).encode()

    def test_http2_support(self, hostname):
        """Test if server supports HTTP/2 using ALPN"""
        context = ssl.SSLContext(protocol=ssl.PROTOCOL_TLS)
        context.set_alpn_protocols(['h2', 'http/1.1'])
        context.verify_mode = ssl.CERT_NONE  # Accept any certificate
        context.options |= ssl.OP_NO_COMPRESSION | ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3

        sock = None
        ssl_sock = None
        
        try:
            sock = socket.create_connection((hostname, 443), timeout=self.timeout)
            ssl_sock = context.wrap_socket(sock, server_hostname=hostname, do_handshake_on_connect=True)
            
            # Check the negotiated protocol
            protocol = ssl_sock.selected_alpn_protocol()
            return protocol == 'h2'
            
        except (socket.error, ssl.SSLError) as e:
            return False
            
        finally:
            # Ensure both sockets are properly closed
            if ssl_sock:
                try:
                    ssl_sock.close()
                except:
                    pass
            if sock:
                try:
                    sock.close()
                except:
                    pass

    def extract_cookies(self, headers):
        """Extract cookies from headers"""
        cookies = []
        header_lines = headers.split('\r\n')
        
        for line in header_lines:
            if line.lower().startswith('set-cookie:'):
                cookie = []
                cookie_data = line[11:].strip().split('; ')
                
                # Get cookie name
                if '=' in cookie_data[0]:
                    name = cookie_data[0].split('=')[0]
                    cookie.append(f"cookie name: {name}")
                
                # Get other attributes
                for attr in cookie_data[1:]:
                    if '=' in attr:
                        key, value = attr.split('=', 1)
                        key = key.lower()
                        if key == 'domain':
                            cookie.append(f"domain name: {value}")
                        elif key == 'expires':
                            cookie.append(f"expires time: {value}")
                
                if cookie:
                    cookies.append(cookie)
        
        return cookies

    def follow_redirect(self, headers):
        """Extract redirect location from headers"""
        header_lines = headers.split('\r\n')
        for line in header_lines:
            if line.lower().startswith('location:'):
                return line[9:].strip()
        return None

    def test_url(self, url, redirect_count=0):
        """Main method to test a URL"""
        if redirect_count > 5:  # Prevent infinite redirects
            print("Error: Too many redirects")
            sys.exit(1)

        url_info = self.parse_url(url)
        hostname = url_info['hostname']
        
        try:
            # First check if hostname is valid
            try:
                socket.gethostbyname(hostname)
            except socket.gaierror:
                print(f"Error: Invalid hostname {hostname}")
                sys.exit(1)

            # Test HTTP/2 support
            supports_http2 = self.test_http2_support(hostname)
            
            # Make HTTPS request to get cookies and other info
            context = ssl.SSLContext(ssl.PROTOCOL_TLS)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            try:
                sock.connect((hostname, 443))
                ssl_sock = context.wrap_socket(sock, server_hostname=hostname)
                request = self.create_request(hostname, url_info['path'])
                ssl_sock.send(request)
                
                # Set shorter timeout for reading response
                ssl_sock.settimeout(self.read_timeout)
                response = b""
                try:
                    # Only read until we get headers (double newline)
                    while b'\r\n\r\n' not in response:
                        chunk = ssl_sock.recv(self.buffer_size)
                        if not chunk:
                            break
                        response += chunk
                except socket.timeout:
                    # If we timeout but have headers, that's okay
                    if b'\r\n\r\n' not in response:
                        raise
                
                response = response.decode('utf-8', errors='ignore')
                headers = response.split('\r\n\r\n')[0]
                cookies = self.extract_cookies(headers)
                
                # Check for 401 status and WWW-Authenticate header
                status_line = headers.split('\r\n')[0]
                status_code = int(status_line.split()[1]) if len(status_line.split()) > 1 else 0
                is_protected = status_code == 401 or 'www-authenticate' in headers.lower()
                
                # Handle redirects (status codes 301, 302, 303, 307, 308)
                if 300 <= status_code < 400 and status_code != 304:
                    redirect_url = self.follow_redirect(headers)
                    if redirect_url:
                        if redirect_url.startswith('/'):
                            # Handle relative redirects
                            redirect_url = f"{url_info['scheme']}://{hostname}{redirect_url}"
                        return self.test_url(redirect_url, redirect_count + 1)
                
                # Print results
                print(f"website: {hostname}")
                print(f"1. Supports http2: {'yes' if supports_http2 else 'no'}")
                print("2. List of Cookies:")
                if cookies:
                    for cookie in cookies:
                        print(*cookie, sep=", ")
                print(f"3. Password-protected: {'yes' if is_protected else 'no'}")
                
            except ssl.SSLError as e:
                print(f"SSL Error: {str(e)}")
                sys.exit(1)
            except socket.error as e:
                print(f"Connection Error: {str(e)}")
                sys.exit(1)
            finally:
                try:
                    ssl_sock.close()
                except:
                    pass
                
        except Exception as e:
            print(f"Error: {str(e)}")
            sys.exit(1)

def main():
    if len(sys.argv) != 2:
        print("Usage: python WebTester.py <url>")
        sys.exit(1)
    
    tester = WebTester()
    tester.test_url(sys.argv[1])

if __name__ == "__main__":
    main()
