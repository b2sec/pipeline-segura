# Pipeline Segura, da B2SEC

Confere a segurança do seu projeto **Flutter** a cada push, a cada PR e toda segunda-feira. Os problemas viram issues no
seu próprio GitHub, com o que fazer, e fecham sozinhas quando você corrige.

| O que confere | Exemplos | Ferramenta |
| --- | --- | --- |
| Código Dart, Android e iOS | Certificado aceito sem conferir, token em SharedPreferences, conexão sem HTTPS, app depurável | Semgrep, com regras da B2SEC |
| Bibliotecas | Pacote do `pubspec.lock` ou do `Podfile.lock` com falha conhecida e correção disponível | Trivy |
| Segredos, no histórico inteiro | Chave de API, senha, a chave que assina o app | Gitleaks |

Ela lê o código, mas não compila nem executa o app. Não substitui um pentest.

## Instalar

1. Copie [`instalar/pipeline-segura.yml`](instalar/pipeline-segura.yml) para `.github/workflows/pipeline-segura.yml` no
   seu repositório. Se a sua branch principal não for `main` nem `master`, troque o nome no arquivo.
2. Faça commit na branch principal. A primeira execução aparece na aba **Actions**, e os achados, na aba **Issues** com
   o rótulo `seguranca`.

Não precisa baixar de novo: as melhorias chegam sozinhas pela `v1`. Para sair, apague o arquivo.

**Custo.** Em repositório privado, usa os minutos do seu plano do GitHub. O plano gratuito inclui cerca de 2.000 por mês
em máquinas Linux, e sem forma de pagamento cadastrada o GitHub para no limite, sem cobrar. Estimamos de 3 a 5 minutos
por execução.

## O que sai do seu repositório

**Nada, se você só instalar o arquivo.** A varredura roda na máquina do GitHub, e a B2SEC não tem acesso ao repositório.

**Se você quiser a B2SEC acompanhando,** peça um código e salve em *Settings > Secrets and variables > Actions*, com o
nome `PAINEL_B2SEC_CODIGO`. A partir daí, vai para o painel da B2SEC só o texto das issues que a pipeline criou:

- a regra, a severidade e a explicação;
- o nome do arquivo e a linha;
- a biblioteca, a versão e o código público da falha (CVE);
- as datas em que a issue abriu e fechou.

Não vão código-fonte, valor de segredo, nome do repositório nem issues escritas por pessoas. Está tudo em
[`scripts/enviar-painel.mjs`](scripts/enviar-painel.mjs). Para parar, apague o secret.

## Ajustes

- **Reprovar achado crítico:** troque `bloquear: false` por `true` no arquivo. Recomendamos resolver os primeiros antes.
- **Aceitar um risco ou marcar alarme falso:** feche a issue como *Close as not planned*. Ela não volta a abrir.
- **Exceções no código:** `// nosemgrep: id-da-regra` na linha, `.trivyignore.yaml` para bibliotecas e `.gitleaksignore`
  para segredos. Segredo de verdade não vira exceção: troque a credencial.
- **`pubspec.lock`:** precisa estar no Git, senão as bibliotecas do Flutter não são conferidas. As do Gradle só são
  conferidas se o projeto tiver `gradle.lockfile`.
- **Chave do Firebase** em `google-services.json` e `firebase_options.dart` não gera alerta, porque ela é pública por
  natureza. Confira as regras de segurança do Firebase e a restrição da chave no Google Cloud.
- **Travar a versão:** quem prefere revisar antes de atualizar pode trocar `@v1` pelo commit no `uses`. Os scripts
  internos continuam seguindo a `v1`.

## Para quem mantém

Todos os projetos usam a tag `v1`. Merge na `main` não muda nada neles até a tag andar.

1. Abra um PR. Os testes rodam a varredura num app com um exemplo de cada problema e em outro sem nenhum: regra que
   deixa de achar, alarme falso ou trecho de código no resultado reprova.
2. Depois do merge e dos testes verdes na `main`, rode `scripts/publicar.sh`. Ele recusa commit sem testes aprovados.
3. Para voltar atrás, `scripts/publicar.sh <commit anterior>`. Vale para todos na execução seguinte.

A `v1` alcança todos os clientes de uma vez, então duas proteções precisam ficar ligadas em *Settings > Rules*: na
`main`, exigir PR e o teste; nas tags `v*`, só administrador cria, move ou apaga. Mudança que exija mexer no arquivo de
quem instalou vira `v2`.

`issues-achados.mjs`, `instalar-scanner.sh` e `scanners.sha256` são cópias do repositório interno da B2SEC.
