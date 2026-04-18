#!/usr/bin/env python3
"""
Docker Helper Script for ThreatIntelBot
"""

import subprocess
import sys
import os

def print_menu():
    print("\n" + "="*60)
    print("🐳 ThreatIntelBot Docker Manager")
    print("="*60)
    print("\nCommands:")
    print("  1. Build Docker Image")
    print("  2. Run CLI Scan (single domain)")
    print("  3. Run Web Dashboard")
    print("  4. Run with Volume (save logs)")
    print("  5. Interactive Mode")
    print("  6. Stop Container")
    print("  7. Clean up")
    print("  0. Exit")
    print("-"*60)

def build_image():
    print("\n🔨 Building Docker image...")
    subprocess.run(["docker", "build", "-t", "threatintelbot", "."])

def run_cli_scan():
    domain = input("\nEnter domain/IP to scan: ")
    print(f"\n🔍 Scanning {domain}...")
    subprocess.run(["docker", "run", "--rm", "threatintelbot", domain])

def run_web_dashboard():
    print("\n🌐 Starting web dashboard on http://localhost:5000")
    print("Press Ctrl+C to stop")
    subprocess.run(["docker", "run", "--rm", "-p", "5000:5000", "--entrypoint", "python", "threatintelbot", "app.py"])

def run_with_volume():
    domain = input("\nEnter domain/IP to scan: ")
    print(f"\n🔍 Scanning {domain} (logs will be saved)")
    subprocess.run(["docker", "run", "--rm", "-v", f"{os.getcwd()}/logs:/app/logs", "threatintelbot", domain])

def interactive_mode():
    print("\n🐚 Entering interactive mode...")
    subprocess.run(["docker", "run", "-it", "--rm", "threatintelbot"])

def stop_container():
    subprocess.run(["docker", "stop", "threatintelbot-web"])

def clean_up():
    print("\n🧹 Cleaning up...")
    subprocess.run(["docker", "system", "prune", "-f"])

if __name__ == "__main__":
    while True:
        print_menu()
        choice = input("\n👉 Choose option: ")
        
        if choice == "1":
            build_image()
        elif choice == "2":
            run_cli_scan()
        elif choice == "3":
            run_web_dashboard()
        elif choice == "4":
            run_with_volume()
        elif choice == "5":
            interactive_mode()
        elif choice == "6":
            stop_container()
        elif choice == "7":
            clean_up()
        elif choice == "0":
            print("\n👋 Goodbye!")
            break
        else:
            print("\n❌ Invalid option")
        
        input("\nPress Enter to continue...")
