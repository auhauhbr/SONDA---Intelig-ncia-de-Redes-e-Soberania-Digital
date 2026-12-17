# Sonda

Analisador de tráfego de rede de código aberto para Linux. O projeto busca dar aos usuários autonomia para investigar a infraestrutura da Internet com ferramentas locais e fontes de informação identificáveis.

**Fase 1 · versão 0.1.0** — O Sonda identifica as interfaces disponíveis no computador e permite escolher uma delas. A captura de pacotes ainda está desabilitada.

## O que já funciona

- A visão geral lista nomes, descrições, endereços IPv4 e IPv6 e a indicação de loopback fornecidos pela libpcap. Um travessão indica informação indisponível.
- Selecione uma interface pela tabela ou pelo seletor superior. Use **Atualizar** ou **F5** na visão geral para refazer a consulta. Se a interface salva desaparecer, o Sonda aguarda uma nova escolha.
- Consulte o sistema operacional, kernel, arquitetura e versões das bibliotecas em **Ambiente**.
- Escolha o tema escuro (padrão) ou claro em **Configurações**. A tela **Sobre** apresenta o projeto e sua licença.

A lista pode incluir dispositivos virtuais e pseudo-dispositivos, como `any`. As descrições são exibidas no idioma fornecido pela libpcap. Passe o ponteiro sobre uma célula para ler o conteúdo completo.

## Privacidade e soberania digital

O Sonda funciona localmente, sem cadastro, telemetria, serviços externos obrigatórios ou envio automático de informações. Execute-o como usuário comum e use apenas redes e interfaces para as quais tenha autorização.

A localização estimada de um endereço IP, o país de registro da organização titular e o controle empresarial respondem a perguntas distintas. O [modelo de soberania](docs/arquitetura.md#soberania-digital) preserva essa diferença e a procedência de cada dado. A tela correspondente ainda não tem dados. O programa não atribui risco com base na nacionalidade de um fornecedor.

O banco SQLite guarda somente o tema e o nome da interface escolhida em `$XDG_CONFIG_HOME/sonda/settings.sqlite3`, por padrão `~/.config/sonda/settings.sqlite3`. Se o banco estiver indisponível na abertura, as alterações valem apenas para a sessão. Endereços, pacotes e credenciais não são gravados.

## Dependências

Use um compilador C++23, CMake 3.22 ou superior, Ninja, pkg-config, Qt 6.4 ou superior (Widgets e SVG), libpcap e SQLite 3. Os testes usam GoogleTest e CTest. O CMake procura as bibliotecas instaladas no sistema.

No CachyOS e no Arch Linux, os pacotes podem ser instalados com o gerenciador do sistema.

```bash
sudo pacman -S --needed gcc cmake ninja pkgconf qt6-base qt6-svg libpcap sqlite gtest
```

## Compilar e executar

Na raiz do projeto, para desenvolvimento com símbolos de depuração, execute os comandos abaixo.

```bash
cmake --preset debug
cmake --build --preset debug
./build/debug/sonda
```

Para a versão otimizada, use o preset Release.

```bash
cmake --preset release
cmake --build --preset release
./build/release/sonda
```

Para instalar apenas para seu usuário, execute `cmake --install build/release --prefix "$HOME/.local"`. O atalho da área de trabalho usa o executável `sonda` disponível no `PATH`. A aplicação recusa execução como root.

## Testes

Após compilar o preset correspondente, execute o CTest.

```bash
ctest --preset debug
ctest --preset release
```

A suíte usa registros de interface construídos em memória, bancos temporários e o plugin Qt `offscreen`. Dispensa Internet, sessão gráfica e privilégios especiais. Para compilar sem GoogleTest, configure com `-DBUILD_TESTING=OFF`.

Para verificar memória e comportamento indefinido com Clang, use um diretório de compilação separado.

```bash
cmake -S . -B build/sanitize -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_COMPILER=clang++ -DSONDA_SANITIZERS=ON
cmake --build build/sanitize
ctest --test-dir build/sanitize --output-on-failure
```

Consulte a [arquitetura e as decisões de projeto](docs/arquitetura.md) para conhecer os módulos, o esquema e as verificações de qualidade.

## Roadmap

1. **Fase 1, disponível** — descoberta de interfaces, desktop, preferências e modelo de soberania.
2. **Fase 2, planejada** — início e interrupção de captura autorizada, com isolamento de privilégios.
3. **Etapas futuras** — análise de protocolos e conexões, infraestrutura, rotas, fontes locais de soberania e relatórios.

## Licença

Distribuído sob a [Licença Pública Geral GNU, versão 3](LICENSE) (`GPL-3.0-only`).
