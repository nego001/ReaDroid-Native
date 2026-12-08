# NegrecoDroid — handoff para Gemini Pro
Checkpoint: 2026-12-08 | R02.2AF concluída (descoberta de assinaturas); próxima etapa R02.2AG.

## Objetivo
Continuar o desenvolvimento real do NegrecoDroid, aplicativo Android de inspeção, edição, análise binária e recuperação segura de projetos/APKs próprios ou autorizados. Não reiniciar o projeto, não substituir funcionalidades reais por protótipos sintéticos e não declarar resultados sem logs/evidências. A prioridade imediata é concluir a segurança da cadeia Gradle, integrar as proteções em branch candidata e então retomar R02.3 (ZIP e SAF).

## Repositório e branches
- https://github.com/nego001/ReaDroid-Native
- main congelada: eb9eedfb4c98f9ab8e69e281ca9a1574abb0724b.
- validation/recovery-r02-android-baseline congelada: 494dd815f7ed092d6b1ec9d8297fa4d49e9bde81.
- docs/negrecodroid-recovery-order: laboratórios de evidência e documentação em docs/roadmap/recovery/.
- lab/recovery-r02-gradle-resolution: referência d09bf8e3bcdb023b0b63de894e0f7a5f58973158.
- lab/recovery-r02-remediated-android: e0ac99375c030059df66838d5a8ba78a2ec868d1, seis jobs Android aprovados.
- lab/recovery-r02-final-matrix: bd8a8d4a13dbc1e1b6cb90b1ffef7fabb31d2782, dez jobs restantes aprovados.
- Nunca fazer merge, publicar APK, release ou OTA sem autorização expressa. APKs debug descartáveis de teste são permitidos nos laboratórios. Não usar segredos ou permissões de escrita em runners de verificação de dependências.

## Evidências verificáveis
| Controle | Resultado | Run GitHub |
|---|---|---|
| Actions fixadas | 16/16; 52/52 identidades de Actions na matriz original | documentação R02.2Q |
| Inventário original | 89 configs, 172 módulos, 165 artefatos | documentação R02.2Q |
| Locks originais estritos | 6 arquivos | 47964021652 |
| Auditor original e mutações | 11/11; 196 sidecars correspondentes | 47964938593 |
| Procedência original | 394/394 (198 downloads diretos adicionais) | 47965905926 |
| OSV original e schema | 172/172, 14 módulos sinalizados, 59 IDs, CycloneDX PASS | 47967085455 |
| Triagem | 59/59 | 47967159642 |
| Preflight | 21/21 POM, dez contratos | 48058563237 |
| Remediação final | 22/22, 89 configs, 174 módulos, 167 artefatos, zero ocorrências OSV | 48060077470 |
| Regressão Android | F1, Hex, Disassembly API 29/35, 6/6, 12/12 comparações de grafo | 48060977092 |
| Locks remediados | 6/6, 167/167 hashes observados, 401 entradas XML | 48061783961 |
| Procedência remediada | 334 hashes históricos + 67 novos downloads = 401/401 | 48062828617 |
| SBOM remediado | CycloneDX 1.5 PASS, 174 PURLs, nova consulta OSV 0 ocorrências | 48063717700 |
| Demais regressões | 10/10: Core e SQLite Linux/Windows/macOS, JNI, ELF Android, Source Checks, OTA Manifest | 48064622498 |
| Descoberta OpenPGP | 4/4 jobs, 401/401 pesquisados, 370 pacotes de assinatura, 31 não encontrados | 48066105462 |

Links dos runs: https://github.com/nego001/ReaDroid-Native/actions/runs/<RUN_ID>

Limitações: zero ocorrências OSV não prova ausência de vulnerabilidades; SBOM é restrito aos módulos Gradle observados, sem arestas completas ou cobertura total de SDK/nativo/runtime. 16/16 refere-se a jobs, não a todos os casos individuais: F1 registrou três skips por API; o controle de referência exclusivo de PR não foi executado no push. A política Gradle permanente não foi integrada. Nenhuma assinatura de fornecedor foi autenticada ainda. Os 370 pacotes são apenas assinaturas descobertas e analisadas sintaticamente, não 370 assinaturas válidas.

## Artefatos críticos (IDs e SHA-256)
Todos são ZIPs de GitHub Actions; verificar digest e CRC antes de extrair. Expiram em 22/12/2026; arquivar evidências verificadas em local durável autorizado antes da expiração.
- 16167782608 grafo remediado: 6058e506533378cbf3f7c6840ddfc632a3329b389e6427ff23fa8b83b87dcf73 (extended-plan.json, online.tsv, offline.tsv, graph.json).
- 16168456375 locks: f28ebb853e702bf9e6c4c238f697124c98c7d9427a03c366126bddc38c037a53 (candidate/, audit.json, before/after, TSVs).
- 16166554681 procedência: de776f08af59eaaac1a88fb144787364fe0fb7e65762e248ba609c80e8a7fa15 (provenance.tsv).
- 16168683736 SBOM: d15fd21693279504bbe7bfeb5b181a89aff173e8d2d04e5ea2c6735bdc5a3afa (remediated-gradle.cdx.json, fresh-osv.json).
- 16171040317 assinatura lote 0: c3f2aabdd5232a60cbb4c4914a07e8272ac291fea141c872424f6cc8fe1ec66e; 94/101.
- 16169333185 assinatura lote 1: ed4ae4e37fe7978a9a73baa9ed7a4d0359a301c7849192915e1aaf6825b362ed; 90/100.
- 16169911907 assinatura lote 2: 4a7a1d35e8192681963e3d7119f054d1932206764df3df1763e3f58ccbe26cb3; 92/100.
- 16170052304 assinatura lote 3: fe87a0486e7ac5596685788f0d389526f5f823f29155384edee9c2ef2aa82fb5; 94/100.

## Próxima etapa R02.2AG — Cryptographic Trust Engine
1. Baixar os quatro ZIPs da pesquisa OpenPGP, validar os digests, CRC, nomes seguros, unicidade e reconciliação das 401 identidades com audit.json e provenance.tsv. Conferir hashes de cada .asc contra signatures.jsonl. Os resultados acima foram conferidos nos logs; os quatro ZIPs ainda precisam de inspeção independente.
2. Consolidar fingerprints e key IDs alegados; nunca confiar automaticamente em key ID curto, chave de keyserver ou fingerprint da própria assinatura. Identificar chaves dos fornecedores por fontes oficiais independentes, incluindo rotação, revogação e escopo de cada chave. Manter evidências e lista de chaves candidatas revisáveis.
3. Verificar assinaturas sobre os bytes exatos já corroborados em ambiente GPG isolado, com keyring restrito, sem auto-importação ou auto-retrieval; registrar VALIDSIG, fingerprint primária/subchave, algoritmo, política de expiração/revogação e falhas. Diferenciar assinatura matematicamente válida de fornecedor autenticado. Chaves não autenticadas, assinaturas ausentes e resultados ambíguos ficam explicitamente não qualificados.
4. Para os 31 sem assinatura encontrada, registrar lacunas e propor política de confiança alternativa, revisão humana e checksums fixados, sem exceções globais silenciosas. Não inventar assinaturas ou declarar ausência absoluta fora dos endpoints consultados.
5. Após aprovação explícita da política de confiança, preparar branch candidata de integração permanente com os 5 lockfiles + verification-metadata.xml e resolução das 22 versões. Garantir bloqueio por padrão, verificação estrita, grafo 89/174/167, testes negativos de adulteração reais, repetição das suítes relevantes e SBOM; jamais alterar main/baseline. Qualificar build reproduzível dentro do escopo efetivamente testado.
6. Encerrar R02.2 somente quando os gates forem comprovados e as exceções documentadas/aprovadas. Retomar R02.3 ZIP/SAF sem reiniciar projeto.

## Método de trabalho
Consultar estado real do GitHub antes de implementar; ler arquivos existentes, produzir commits pequenos e reversíveis, usar SHAs fixos de Actions, verificar logs e artefatos. Se não tiver acesso à ferramenta GitHub, pedir ao usuário acesso via ferramenta autorizada ou fornecer comandos exatos para execução local; jamais fingir acesso. Não pedir tokens no chat. Reportar em português brasileiro com números reais, links, commits, falhas, pendências e próximo passo. Não confundir job iniciado com homologado. Não repetir planos sem executar quando houver ferramentas. Documentar cada checkpoint em docs/roadmap/recovery/.
