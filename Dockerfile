FROM python:3.12-slim

# veraPDF (validação PDF/A). Se a URL padrão mudar, passe --build-arg VERAPDF_URL=...
ARG VERAPDF_URL=https://software.verapdf.org/rel/1.26/verapdf-greenfield-1.26.2-installer.zip
# SHA-256 do instalador (obrigatório): calcule com `sha256sum` do arquivo baixado do site oficial
# e passe com --build-arg VERAPDF_SHA256=<hash>
ARG VERAPDF_SHA256

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl unzip \
 && rm -rf /var/lib/apt/lists/*

# Java do Eclipse Temurin, e não o do Debian: com o openjdk-21 do Debian o instalador do veraPDF
# falha com ArrayIndexOutOfBoundsException.
COPY --from=eclipse-temurin:21-jre /opt/java/openjdk /opt/java/openjdk
ENV JAVA_HOME=/opt/java/openjdk PATH="/opt/java/openjdk/bin:${PATH}"

RUN test -n "$VERAPDF_SHA256" || (echo "ERRO: informe --build-arg VERAPDF_SHA256=<hash>" && exit 1)
RUN curl -fsSL -o /tmp/verapdf.zip "$VERAPDF_URL" \
 && echo "$VERAPDF_SHA256  /tmp/verapdf.zip" | sha256sum -c - \
 && unzip -q /tmp/verapdf.zip -d /tmp/verapdf \
 && printf '%s\n' \
    '<AutomatedInstallation langpack="eng">' \
    '<com.izforge.izpack.panels.htmlhello.HTMLHelloPanel id="welcome"/>' \
    '<com.izforge.izpack.panels.target.TargetPanel id="install_dir"><installpath>/opt/verapdf</installpath></com.izforge.izpack.panels.target.TargetPanel>' \
    '<com.izforge.izpack.panels.packs.PacksPanel id="sdk_pack_select"><pack index="0" name="veraPDF GUI" selected="true"/><pack index="1" name="veraPDF Mac and *nix Scripts" selected="true"/></com.izforge.izpack.panels.packs.PacksPanel>' \
    '<com.izforge.izpack.panels.install.InstallPanel id="install"/>' \
    '<com.izforge.izpack.panels.finish.FinishPanel id="finish"/>' \
    '</AutomatedInstallation>' > /tmp/auto-install.xml \
 && java -DINSTALL_PATH=/opt/verapdf -jar /tmp/verapdf/verapdf-*/verapdf-izpack-installer-*.jar /tmp/auto-install.xml \
 && ln -s /opt/verapdf/verapdf /usr/local/bin/verapdf \
 && rm -rf /tmp/verapdf /tmp/verapdf.zip /tmp/auto-install.xml \
 && verapdf --version

WORKDIR /app
COPY pyproject.toml ./
COPY app ./app
RUN pip install --no-cache-dir .

RUN useradd --system --no-create-home valida && chown -R valida /app
USER valida

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD curl -fsS http://localhost:8000/healthz || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
