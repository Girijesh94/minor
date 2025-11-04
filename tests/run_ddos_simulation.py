"""
DDoS Simulation Orchestrator
Runs the IDS and launches DDoS attacks simultaneously to demonstrate detection
"""
import subprocess
import time
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

def print_banner():
    """Print simulation banner"""
    print("\n" + "="*80)
    print(" "*20 + "DDoS ATTACK SIMULATION & DETECTION")
    print("="*80)
    print("\nThis script will:")
    print("  1. Start the IDS in monitoring mode")
    print("  2. Launch simulated DDoS attacks")
    print("  3. Demonstrate real-time detection and alerting")
    print("\n" + "="*80 + "\n")

def run_attack_script(script_name, delay=2):
    """
    Run an attack script after a delay
    
    Args:
        script_name: Name of the attack script
        delay: Seconds to wait before launching attack
    """
    print(f"\n[*] Scheduling {script_name} in {delay} seconds...")
    time.sleep(delay)
    
    print(f"[*] Launching {script_name}...")
    script_path = os.path.join(os.path.dirname(__file__), script_name)
    
    try:
        result = subprocess.run(
            [sys.executable, script_path],
            capture_output=True,
            text=True,
            timeout=30
        )
        print(result.stdout)
        if result.stderr and "WARNING" not in result.stderr:
            print(f"[!] Error: {result.stderr}")
    except subprocess.TimeoutExpired:
        print(f"[!] {script_name} timed out")
    except Exception as e:
        print(f"[!] Error running {script_name}: {e}")

def main():
    """Main orchestrator function"""
    print_banner()
    
    # Menu for attack selection
    print("Select DDoS Attack Type:")
    print("  [1] SYN Flood (TCP)")
    print("  [2] UDP Flood")
    print("  [3] ICMP Flood (Ping)")
    print("  [4] Mixed Attack (All types)")
    print("  [5] Run All Attacks Sequentially")
    print("  [0] Exit")
    
    choice = input("\nEnter choice [1-5, 0 to exit]: ").strip()
    
    attack_map = {
        "1": "ddos_syn_flood.py",
        "2": "ddos_udp_flood.py",
        "3": "ddos_icmp_flood.py",
        "4": "ddos_mixed_attack.py"
    }
    
    if choice == "0":
        print("\n[*] Exiting...")
        return
    
    if choice == "5":
        # Run all attacks
        print("\n" + "="*80)
        print("RUNNING ALL ATTACKS SEQUENTIALLY")
        print("="*80)
        print("\nMake sure the IDS is running in another terminal!")
        print("Start the IDS with: python src/main.py")
        print("Select interface: \\Device\\NPF_Loopback (option 9)")
        
        input("\nPress Enter when IDS is ready...")
        
        for name, script in attack_map.items():
            print(f"\n--- Attack {name}/4 ---")
            run_attack_script(script, delay=3)
            time.sleep(2)  # Pause between attacks
        
        print("\n" + "="*80)
        print("ALL ATTACKS COMPLETED")
        print("="*80)
        print("\nCheck the IDS terminal for alerts!")
        
    elif choice in attack_map:
        # Run single attack
        script = attack_map[choice]
        print("\n" + "="*80)
        print(f"RUNNING: {script}")
        print("="*80)
        print("\nMake sure the IDS is running in another terminal!")
        print("Start the IDS with: python src/main.py")
        print("Select interface: \\Device\\NPF_Loopback (option 9)")
        
        input("\nPress Enter when IDS is ready...")
        
        run_attack_script(script, delay=2)
        
        print("\n" + "="*80)
        print("ATTACK COMPLETED")
        print("="*80)
        print("\nCheck the IDS terminal for alerts!")
    else:
        print("\n[!] Invalid choice")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Simulation interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
