# valida-sign — Design

Data: 2026-11-16

## Intenção e motivo
A equipe valida lotes de PDFs de cartório. Hoje cada assinatura é validada
individualmente em validar.iti.gov.br. Queremos uma aplicação interna que valide o
lote inteiro de uma vez, sem enviar os arquivos para fora da rede da empresa, e
entregue um relatório baixável.

## Objetivos
- Receber vários PDFs (típico: menos de 10; máximo visto: 17) via navegador.
- Para cada arquivo, informar:
  1. Assinatura(s) digital(is): válida ou não, e o motivo quando inválida.
  2. Tipo da assinatura: **qualificada** (certificado ICP-Brasil) ou **avançada**
     (outro certificado, ex.: gov.br), conforme Lei 14.063/2020.
  3. Conformidade PDF/A (e qual nível/parte).
- Baixar relatório do lote em planilha (Excel e/ou CSV), uma linha por assinatura
  (arquivo sem assinatura aparece com uma linha indicando "sem assinatura").
- Uso por toda a equipe, sem instalar nada nas máquinas.
- Preparada para virar SaaS no futuro: login e limites de uso (arquivos por lote,
  tamanho por arquivo) são **configuráveis** (variáveis de ambiente/arquivo de
  configuração), com login desligado por padrão e uma camada de autenticação e de
  limites isolada, para depois acrescentar usuários, planos e multi-tenant.

## Não objetivos
- Assinar documentos ou corrigir PDFs.
- Formatos além de PDF (.p7s, XML).
- Verificação de metadados.
- Substituir o validador oficial do ITI como referência jurídica.
- Autenticação sofisticada, histórico persistente, banco de dados.

## Anti-objetivos (falha mesmo funcionando)
- Arquivos saírem da rede interna ou ficarem guardados após o processamento.
- Marcar "válida" quando a revogação não pôde ser verificada, sem avisar.
- Assinatura íntegra com cadeia fora da ICP-Brasil: válida e avançada, com aviso explícito (decisão do usuário).

## Restrições
- Roda em servidor interno da empresa (Docker), acessado por navegador.
- Sem envio de PDFs a serviços externos. Únicas conexões externas permitidas:
  consulta de revogação (LCR/OCSP) e download de LCR, sem enviar o documento.
- Se a revogação não puder ser verificada, o resultado indica isso explicitamente.
- Raízes de confiança ICP-Brasil embutidas na aplicação, com forma de atualizar.
- Arquivos tratados em memória/pasta temporária e apagados ao fim da requisição.

## Abordagens consideradas
- **A. Web em servidor interno (escolhida):** instalação e atualização em um só
  lugar; arquivos ficam na rede interna.
- **B. Programa instalado por máquina:** arquivos nunca saem do PC, mas exige
  instalar/atualizar em cada máquina. Reserva caso não haja servidor.
- **C. Web local em cada máquina:** privacidade do B, mesma dificuldade de
  instalação, sem ganho sobre B.

## Decisões do usuário
- Abordagem A.
- Design aprovado em 2026-11-16, com login e limites configuráveis para futuro SaaS.
- Qualificada vs. avançada pela cadeia de certificados (ICP-Brasil = qualificada).
- Relatório em planilha, linha por arquivo/assinatura, coluna com motivo de falha.
- Verificação de metadados fica fora do escopo (retirada a pedido).

## Escolhas minhas (a conferir)
- Python + FastAPI; pyHanko para assinaturas; veraPDF para PDF/A; empacotado em Docker.
- Interface simples de uma página: arrastar arquivos, ver tabela de resultados,
  botão de baixar planilha. Limite de ~50 arquivos/lote e tamanho por arquivo.
- PDF/A: aceitar qualquer parte/nível (1, 2, 3, 4); relatório mostra qual.
- Login configurável (desligado por padrão na rede interna; ligável por configuração).
- Limite de arquivos por lote e tamanho por arquivo configuráveis (padrão ~50 arquivos).

## Deixado para quem for construir
- Estrutura do código, layout visual, nomes de colunas exatos, política de
  atualização das raízes ICP-Brasil, tratamento de PDFs corrompidos/protegidos.
