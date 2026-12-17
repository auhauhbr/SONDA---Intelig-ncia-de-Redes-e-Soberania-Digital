# Arquitetura do Sonda

## Responsabilidades e dependências

| Alvo | Diretório | Responsabilidade |
| --- | --- | --- |
| `sonda` | `src/app` | Inicializa o Qt, resolve o caminho XDG e conecta os serviços à janela. |
| `sonda_core` | `src/core` | Define tipos C++ de configuração e interface de rede, sem dependências de GUI. |
| `sonda_capture` | `src/capture` | Converte a lista da libpcap em valores independentes da biblioteca. |
| `sonda_storage` | `src/storage` | Inicializa o SQLite, verifica a versão e lê ou grava preferências. |
| `sonda_sovereignty` | `src/sovereignty` | Define o modelo de procedência de dados para uso futuro. |
| `sonda_ui` | `src/ui` e `resources` | Apresenta os estados do aplicativo com Qt Widgets, temas e ícones incorporados. |

O executável é o ponto de composição. A janela recebe os valores iniciais e duas funções em `WindowServices`, uma para listar interfaces e outra para salvar preferências. Essa fronteira permite testar falhas e mudanças na lista sem acessar a rede ou o banco real. A janela não inclui cabeçalhos da libpcap ou do SQLite.

Os widgets pertencem à árvore de objetos do Qt. O armazenamento permanece vivo durante toda a execução da janela. Ponteiros inteligentes com destruidores específicos liberam listas da libpcap, conexões e instruções do SQLite até quando uma exceção interrompe a operação.

## Descoberta de interfaces

A abertura da janela e a atualização manual fazem uma consulta síncrona a `pcap_findalldevs`. Cada registro é copiado antes de liberar a lista. O sinalizador `PCAP_IF_LOOPBACK` identifica loopback independentemente do nome do dispositivo. A conversão com `inet_ntop` considera somente IPv4 e IPv6, ignora ponteiros nulos e remove endereços repetidos por família.

A seleção acompanha o nome original, pois a ordem da lista pode mudar. O foco do teclado não constitui uma escolha. Uma atualização bloqueia sinais de seleção durante a reconstrução da tabela. Se o nome salvo desaparecer, a preferência continua disponível para uma eventual reconexão. Uma lista vazia é distinta de uma falha de consulta. Em caso de falha, a janela remove resultados antigos, mostra o erro e permite nova tentativa.

O programa não abre sessões de captura. A enumeração não comprova permissão para capturar. Não há alterações de permissões ou capabilities.

## Preferências e esquema

Como o único conteúdo persistente é configuração, o aplicativo usa `QStandardPaths::AppConfigLocation` e não precisa de um diretório separado para dados de tráfego.

- O esquema inicial é criado em transação. `PRAGMA user_version` passa de 0 para 1 após a criação da tabela. Uma versão desconhecida interrompe a abertura sem recriar o banco.
- A tabela `settings` aceita uma única linha com `id = 1`, `theme` igual a `dark` ou `light` e `interface_name` opcional. Banco sem linha significa tema escuro e nenhuma seleção.
- Cada alteração explícita substitui a linha em uma única instrução parametrizada. A espera por bloqueio é limitada a 500 ms. Falhas de gravação deixam um aviso visível e a próxima alteração tenta salvar novamente.
- Em caso de falha na inicialização, a janela usa preferências temporárias. Antes de investigar um arquivo corrompido ou de versão incompatível, feche a aplicação e preserve uma cópia do banco.

## Soberania digital

`ResourceProfile` reúne cinco observações independentes. Cada `Finding<T>` pode conter um valor de tipo `T`, `Unknown` (nenhuma informação disponível, estado inicial) ou `Indeterminate` (evidências insuficientes ou conflitantes).

| Campo | Interpretação prevista |
| --- | --- |
| `estimatedIpCountry` | País estimado para o IP. Não comprova a localização física do equipamento. |
| `asn` | Número de sistema autônomo de 32 bits associado ao recurso pela fonte. |
| `resourceHolder` | Organização titular do recurso de rede. |
| `registrationCountry` | País de registro dessa organização. |
| `corporateController` | Controlador empresarial, quando houver evidência verificável. |

Cada observação tem metadados opcionais próprios. `source` identifica a fonte, `updated` registra o dia de atualização em `std::chrono::sys_days` e `confidence` expressa confiança baixa, média ou alta na evidência. A ausência de avaliação permanece explícita. O grau de confiança não é uma nota de risco. Nenhum campo é deduzido da nacionalidade de outro.

Esta versão mantém o modelo apenas em código e testes. Não há consultas externas, base de geolocalização, persistência dessas observações ou cálculo de pontuação.

## Validação de desenvolvimento

Os presets geram `compile_commands.json` em cada diretório de build. Para executar as verificações abaixo, instale as ferramentas do Clang e configure o diretório `build/sanitize` conforme o README. Usar o banco de compilação do Clang evita opções específicas do GCC nos parâmetros do Qt.

```bash
find src tests \( -name '*.h' -o -name '*.cpp' \) -print0 | xargs -0 clang-format --dry-run -Werror
find src tests -name '*.cpp' -print0 | xargs -0 -n1 clang-tidy -p build/sanitize
```

Para verificar a integração real, execute o aplicativo como usuário comum, compare os nomes com as interfaces locais e atualize a lista. A libpcap pode expor fontes adicionais, como dispositivos de monitoramento e barramentos. Verifique a preferência escolhida após reabrir a janela. Não registre endereços ou capturas de tela do ambiente real no repositório.
