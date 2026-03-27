from app.scanner import APIScanner

def main():
    print("=== API Sentinel Security Scanner ===")
    target = input("Digite a URL alvo (ex: https://google.com): ").strip()
    
    if not target.startswith("http"):
        print("Erro: A URL deve começar com http:// ou https://")
        return

    scanner = APIScanner(target)
    scanner.scan()

if __name__ == "__main__":
    main()