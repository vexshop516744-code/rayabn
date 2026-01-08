# -*- coding: utf-8 -*-
import argparse
import os
import subprocess
from urllib.parse import urlparse
from datetime import datetime

def run_scan(command, output_file):
    """Runs a command and saves its output to a file."""
    try:
        print(f"[*] Running command: {' '.join(command)}")
        # Using a timeout to prevent infinitely long scans
        result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=300)
        with open(output_file, 'w') as f:
            f.write(result.stdout)
        print(f"[+] Scan results saved to {output_file}")
        return True
    except FileNotFoundError:
        print(f"[!] Error: Command not found. Make sure the tool is installed and in your PATH.")
        return False
    except subprocess.CalledProcessError as e:
        print(f"[!] Error running command: {' '.join(command)}")
        print(f"    Output:\n{e.stderr}")
        return False
    except subprocess.TimeoutExpired:
        print(f"[!] Command '{' '.join(command)}' timed out.")
        return False
    except Exception as e:
        print(f"[!] An unexpected error occurred: {e}")
        return False

def generate_report(target_url, output_dir, nmap_file, nikto_file):
    """Generates a combined report from scan results."""
    report_file = os.path.join(output_dir, "vulnerability_report.txt")

    print("\n" + "="*20 + " Generating Report " + "="*20)

    with open(report_file, 'w', encoding='utf-8') as f:
        f.write("="*50 + "\n")
        f.write(f"Vulnerability Scan Report for: {target_url}\n")
        f.write(f"Report Generated On: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("="*50 + "\n\n")

        f.write("-" * 20 + " Nmap Scan Results " + "-" * 20 + "\n\n")
        if os.path.exists(nmap_file):
            with open(nmap_file, 'r', encoding='utf-8') as nmap_results:
                f.write(nmap_results.read())
        else:
            f.write("Nmap scan did not complete or results are unavailable.\n")

        f.write("\n\n")

        f.write("-" * 20 + " Nikto Scan Results " + "-" * 20 + "\n\n")
        if os.path.exists(nikto_file):
            with open(nikto_file, 'r', encoding='utf-8') as nikto_results:
                f.write(nikto_results.read())
        else:
            f.write("Nikto scan did not complete or results are unavailable.\n")

    absolute_path = os.path.abspath(report_file)
    print(f"[+] Combined report saved to {report_file}")
    print(f"\n[***] مكان ملف التقرير: {absolute_path} [***]")
    return report_file

def main():
    parser = argparse.ArgumentParser(description='أداة فحص الثغرات الأمنية للمواقع')
    parser.add_argument('url', help='رابط الموقع المراد فحصه')
    args = parser.parse_args()

    target_url = args.url

    try:
        parsed_url = urlparse(target_url)
        if not parsed_url.scheme or not parsed_url.netloc:
            print("خطأ: صيغة الرابط غير صالحة. يرجى إدخال رابط كامل (مثال: http://example.com)")
            return

        target_host = parsed_url.netloc
        print(f"الهدف: {target_url}")
        print(f"المضيف: {target_host}")

        output_dir = "scan_reports"
        os.makedirs(output_dir, exist_ok=True)

        nmap_output_file = os.path.join(output_dir, "nmap_results.txt")
        nikto_output_file = os.path.join(output_dir, "nikto_results.txt")

        print("\n" + "="*20 + " Starting Nmap Scan " + "="*20)
        nmap_command = ["nmap", "-sV", "-T4", target_host]
        run_scan(nmap_command, nmap_output_file)

        print("\n" + "="*20 + " Starting Nikto Scan " + "="*20)
        nikto_command = ["nikto", "-h", target_host]
        run_scan(nikto_command, nikto_output_file)

        generate_report(target_url, output_dir, nmap_output_file, nikto_output_file)

    except Exception as e:
        print(f"حدث خطأ: {e}")

if __name__ == '__main__':
    main()
