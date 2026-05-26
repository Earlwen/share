import os
import subprocess
import re
from datetime import datetime
from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

app = FastAPI()

# Enable CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from typing import List

class RunScriptRequest(BaseModel):
    username: str
    password: str
    machine_names: List[str]
    incident_number: str

@app.post("/api/run-script")
async def run_script(request: RunScriptRequest):
    results = []
    outputs_dir = os.path.join(os.path.dirname(__file__), "outputs")
    os.makedirs(outputs_dir, exist_ok=True)
    
    try:
        # Path to the script to execute
        script_path = os.path.join(os.path.dirname(__file__), "execute_task.py")
        
        for machine in request.machine_names:
            machine_clean = machine.strip()
            if not machine_clean:
                continue
                
            # Run the script for each machine
            process = subprocess.run(
                ["python3", script_path, request.username, request.password, machine_clean, request.incident_number],
                capture_output=True,
                text=True,
                check=False # We handle errors per machine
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
            
            # Save to file: time - machine - incident_number.cfg
            # Format time: YYYYMMDD_HHMMSS
            now = datetime.now().strftime("%Y%m%d_%H%M%S")
            # Replace characters that might be invalid for filenames
            safe_machine = machine_clean.replace(".", "_").replace("/", "_").replace("\\", "_")
            safe_incident = request.incident_number.replace(".", "_").replace("/", "_").replace("\\", "_")
            filename = f"{now} - {safe_machine} - {safe_incident}.cfg"
            file_path = os.path.join(outputs_dir, filename)
            
            with open(file_path, "w") as f:
                f.write(output_content)
            
            results.append(f"\n(Output saved to: {filename})\n")
            results.append("\n")
        
        return {"output": "\n".join(results)}
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=500, detail=f"Script execution failed: {e.stderr}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/history")
async def get_history():
    outputs_dir = os.path.join(os.path.dirname(__file__), "outputs")
    if not os.path.exists(outputs_dir):
        return []
    
    history = []
    # Pattern: YYYYMMDD_HHMMSS - machine - incident.cfg
    pattern = re.compile(r"^(\d{8}_\d{6}) - (.*) - (.*)\.cfg$")
    
    files = sorted(os.listdir(outputs_dir), reverse=True)
    for filename in files:
        match = pattern.match(filename)
        if match:
            timestamp_str, machine, incident = match.groups()
            try:
                # Convert YYYYMMDD_HHMMSS to a readable format
                dt = datetime.strptime(timestamp_str, "%Y%m%d_%H%M%S")
                readable_time = dt.strftime("%Y-%m-%d %H:%M:%S")
                
                with open(os.path.join(outputs_dir, filename), "r") as f:
                    output = f.read()
                
                history.append({
                    "timestamp": readable_time,
                    "machine": machine.replace("_", "."), # Revert some underscores for display
                    "incident": incident,
                    "output": output,
                    "filename": filename
                })
            except Exception:
                continue
                
    return history

@app.get("/")
async def read_index():
    return FileResponse(os.path.join(os.path.dirname(__file__), "index.html"))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8089)
