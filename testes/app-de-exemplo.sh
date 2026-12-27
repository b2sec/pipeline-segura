#!/usr/bin/env bash
# Cria um projeto Flutter mínimo: "ruim" tem um exemplo de cada problema; "bom", o jeito certo de fazer o mesmo.
# É gerado na hora para que nenhuma credencial falsa ou biblioteca vulnerável fique guardada neste repositório.
#   app-de-exemplo.sh ruim|bom pasta
set -euo pipefail
tipo="$1"; pasta="$2"
mkdir -p "$pasta"/{lib,ios/Runner,android/app/src/{main/res/xml,debug}}
cd "$pasta"
git init -q -b main
git config user.email teste@example.com
git config user.name Teste

# Vale para os dois: permitido em desenvolvimento, e a chave do Firebase não é segredo.
echo '<manifest><application android:usesCleartextTraffic="true" android:debuggable="true"/></manifest>' > android/app/src/debug/AndroidManifest.xml
chave="AIza$(head -c 200 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 35)"
head -c 300 /dev/urandom > android/app/debug.keystore
echo "const apiKey = '$chave';" > lib/firebase_options.dart
echo "{\"current_key\": \"$chave\"}" > android/app/google-services.json

if [ "$tipo" = ruim ]; then
  cat > lib/main.dart <<'D'
final client = HttpClient()..badCertificateCallback = (X509Certificate c, String h, int p) => true;
Future<void> entrar(String token) async {
  await prefs.setString('auth_token', token);
  debugPrint('entrou com $token');
  await http.get(Uri.parse('http://api.exemplo.com.br/perfil'));
}
final iv = IV.fromUtf8('0123456789abcdef');
onReceivedServerTrustAuthRequest: (c, x) async => ServerTrustAuthResponse(action: ServerTrustAuthResponseAction.PROCEED),
D
  printf 'name: exemplo\nflutter:\n  assets:\n    - .env\n' > pubspec.yaml
  printf 'packages:\n  dio:\n    dependency: "direct main"\n    description: {name: dio, url: "https://pub.dev"}\n    source: hosted\n    version: "4.0.6"\n' > pubspec.lock
  echo '<manifest><application android:usesCleartextTraffic="true" android:debuggable="true"/></manifest>' > android/app/src/main/AndroidManifest.xml
  echo '<network-security-config><base-config><trust-anchors><certificates src="user"/></trust-anchors></base-config></network-security-config>' > android/app/src/main/res/xml/network_security_config.xml
  printf "signingConfigs { release { storePassword 'Exemplo%s' } }\n" 123 > android/app/build.gradle
  printf 'storePassword=Exemplo%s\n' 123 > android/key.properties
  printf '<dict><key>NSAllowsArbitraryLoads</key>\n<true/></dict>\n' > ios/Runner/Info.plist
  head -c 300 /dev/urandom > android/app/upload-keystore.jks
  git add -A && git commit -qm 'primeira versão'
  # Segredo apagado depois continua no histórico.
  echo "github = ghp_$(head -c 200 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 36)" > lib/chaves.txt
  git add -A && git commit -qm 'chave' && git rm -q lib/chaves.txt && git commit -qm 'remove a chave'
else
  cat > lib/main.dart <<'D'
final client = HttpClient()..badCertificateCallback = (c, h, p) => kDebugMode && h == 'localhost';
// client.badCertificateCallback = (c, h, p) => true;
Future<void> entrar(String token) async {
  await storage.write(key: 'auth_token', value: token);
  await prefs.setString('fcm_token', push);
  debugPrint('entrou');
  await http.get(Uri.parse('https://api.exemplo.com.br/perfil'));
  await http.get(Uri.parse('http://10.0.2.2:3000/perfil'));
}
final iv = IV.fromSecureRandom(16);
D
  printf 'name: exemplo\nflutter:\n  assets:\n    - assets/logo.png\n' > pubspec.yaml
  printf 'packages:\n  http:\n    dependency: "direct main"\n    description: {name: http, url: "https://pub.dev"}\n    source: hosted\n    version: "1.6.0"\n' > pubspec.lock
  mkdir -p android/app/src/release && echo '<network-security-config><base-config/><debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>' > android/app/src/release/network_security_config.xml
  echo '<manifest><application android:label="Exemplo"/></manifest>' > android/app/src/main/AndroidManifest.xml
  echo '<network-security-config><base-config><trust-anchors><certificates src="system"/></trust-anchors></base-config><debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>' > android/app/src/main/res/xml/network_security_config.xml
  printf "signingConfigs { release { storePassword keystoreProperties['storePassword'] } }\n" > android/app/build.gradle
  printf 'storePassword = keystoreProperties["storePassword"] as String\n' > android/app/build.gradle.kts
  echo '<dict><key>NSAppTransportSecurity</key><dict/></dict>' > ios/Runner/Info.plist
  git add -A && git commit -qm 'primeira versão'
fi
