import sys
import json

def main():
    if len(sys.argv) < 4:
        print("Error: Missing arguments")
        sys.exit(1)

    username = sys.argv[1]
    password = sys.argv[2]
    machine_name = sys.argv[3]
    incident_number = sys.argv[4] if len(sys.argv) > 4 else "N/A"

    # Simulate some processing
    result = {
        "status": "success",
        "incident": incident_number,
        "message": f"Successfully executed task on machine '{machine_name}' for user '{username}' (Incident: {incident_number}).",
        "details": {
            "user": username,
            "machine": machine_name,
            "incident": incident_number,
            "timestamp": "2024-05-20 10:00:00" # Placeholder
        }
    }

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
