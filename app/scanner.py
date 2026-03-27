import requests
import json
import os
from datetime import datetime
from colorama import Fore, Style, init

init(autoreset=True)

class APIScanner:
    def __init__(self, url):
        self.url = url
        self.security_headers = {
            "Content-Security-Policy": "Previne XSS e ataques de injeção.",
            "Strict-Transport-Security": "Força conexões HTTPS (HSTS).",
            "X-Content-Type-Options": "Impede o sniffing de MIME-type.",
            "X-Frame-Options": "Previne ataques de Clickjacking.",
            "X-XSS-Protection": "Filtro básico contra Cross-Site Scripting."
        }

    def scan(self):
        try:
            response = requests.get(self.url, timeout=10)
            results = {
                "url": self.url,
                "timestamp": datetime.now().isoformat(),
                "status_code": response.status_code,
                "analysis": {}
            }

            print(f"\n{Fore.CYAN}--- Analisando: {self.url} ---{Style.RESET_ALL}")

            for header, description in self.security_headers.items():
                present = header in response.headers
                results["analysis"][header] = {
                    "present": present,
                    "info": description
                }
                
                status = f"{Fore.GREEN}[✅] PRESENTE" if present else f"{Fore.RED}[❌] AUSENTE"
                print(f"{status} {Fore.WHITE}{header}")

            self._save_report(results)
            return results

        except Exception as e:
            print(f"{Fore.RED}Erro na requisição: {e}")
            return None

    def _save_report(self, data):
        if not os.path.exists('reports'):
            os.makedirs('reports')
        
        filename = f"reports/scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(data, f, indent=4)
        print(f"\n{Fore.YELLOW}Relatório salvo em: {filename}")