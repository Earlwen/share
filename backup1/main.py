import os
import json
import subprocess
import re
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

class SimpleHTTPRequestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed_path = urlparse(self.path)
        
        if parsed_path.path == '/':
            self.serve_file('index.html', 'text/html')
        elif parsed_path.path == '/api/history':
            self.handle_get_history()
        else:
            self.send_error(404, "File Not Found")

    def do_POST(self):
        parsed_path = urlparse(self.path)
        
        if parsed_path.path == '/api/run-script':
            self.handle_run_script()
        else:
            self.send_error(404, "Endpoint Not Found")

    def serve_file(self, filename, content_type):
        try:
            file_path = os.path.join(os.path.dirname(__file__), filename)
            with open(file_path, 'rb') as f:
                content = f.read()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', len(content))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, str(e))

    def handle_get_history(self):
        outputs_dir = os.path.join(os.path.dirname(__file__), "outputs")
        if not os.path.exists(outputs_dir):
            self.send_json([])
            return
        
        history = []
        pattern = re.compile(r"^(\d{8}_\d{6}) - (.*) - (.*)\.cfg$")
        
        try:
            files = sorted(os.listdir(outputs_dir), reverse=True)
            for filename in files:
                match = pattern.match(filename)
                if match:
                    timestamp_str, machine, incident = match.groups()
                    try:
                        dt = datetime.strptime(timestamp_str, "%Y%m%d_%H%M%S")
                        readable_time = dt.strftime("%Y-%m-%d %H:%M:%S")
                        
                        with open(os.path.join(outputs_dir, filename), "r") as f:
                            output = f.read()
                        
                        history.append({
                            "timestamp": readable_time,
                            "machine": machine.replace("_", "."),
                            "incident": incident,
                            "output": output,
                            "filename": filename
                        })
                    except Exception:
                        continue
            self.send_json(history)
        except Exception as e:
            self.send_error(500, str(e))

    def handle_run_script(self):
        content_length = int(self.headers['Content-Length'])
        post_data = self.rfile.read(content_length)
        request_data = json.loads(post_data.decode('utf-8'))
        
        username = request_data.get('username')
        password = request_data.get('password')
        machine_names = request_data.get('machine_names', [])
        incident_number = request_data.get('incident_number')
        
        results = []
        outputs_dir = os.path.join(os.path.dirname(__file__), "outputs")
        os.makedirs(outputs_dir, exist_ok=True)
        
        try:
            script_path = os.path.join(os.path.dirname(__file__), "execute_task.py")
            
            for machine in machine_names:
                machine_clean = machine.strip()
                if not machine_clean:
                    continue
                    
                process = subprocess.run(
                    ["python3", script_path, username, password, machine_clean, incident_number],
                    capture_output=True,
                    text=True,
                    check=False
                )
                
                output_content = ""
                if process.returncode == 0:
                    output_content = process.stdout
                    results.append(f"--- Results for {machine_clean} ---")
                    results.append(output_content)
                else:
                    output_content = f"Error: {process.stderr}"
                    results.append(f"--- Error for {machine_clean} ---")
                    results.append(output_content)
                
                now = datetime.now().strftime("%Y%m%d_%H%M%S")
                safe_machine = machine_clean.replace(".", "_").replace("/", "_").replace("\\", "_")
                safe_incident = incident_number.replace(".", "_").replace("/", "_").replace("\\", "_")
                filename = f"{now} - {safe_machine} - {safe_incident}.cfg"
                file_path = os.path.join(outputs_dir, filename)
                
                with open(file_path, "w") as f:
                    f.write(output_content)
                
                results.append(f"\n(Output saved to: {filename})\n")
                results.append("\n")
            
            self.send_json({"output": "\n".join(results)})
        except Exception as e:
            self.send_error(500, str(e))

    def send_json(self, data):
        content = json.dumps(data).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(content))
        self.end_headers()
        self.wfile.write(content)

def run(server_class=HTTPServer, handler_class=SimpleHTTPRequestHandler, port=8089):
    server_address = ('0.0.0.0', port)
    httpd = server_class(server_address, handler_class)
    print(f"Starting server on http://localhost:{port}...")
    httpd.serve_forever()

if __name__ == '__main__':
    run()
