# syntax=docker/dockerfile:1
#
# API Vault 多阶段构建：
#   1) node:24-alpine   构建 web/ 前端（Vue 3 + Vite），产物输出到 internal/web/dist
#   2) golang:1.27-alpine  CGO_ENABLED=0 构建单二进制（ldflags 注入 version/commit/date）
#   3) gcr.io/distroless/static-debian12:nonroot  非 root 运行时（无 shell、无包管理器）
#
# 构建示例：
#   docker build -t apivault:dev --build-arg VERSION=0.1.0 --build-arg COMMIT=$(git rev-parse --short HEAD) .
# 运行示例（主密钥由宿主环境变量注入，详见 docker-compose.yml）：
#   docker run -d --name apivault -p 127.0.0.1:8080:8080 \
#     -e APIVAULT_MASTER_KEY="$APIVAULT_MASTER_KEY" -v apivault-data:/data apivault:dev

# ---------- 阶段 1：前端构建 ----------
FROM node:24-alpine AS web
WORKDIR /src/web
# 先复制依赖清单以利用 Docker 层缓存
COPY web/package*.json ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY web/ ./
# vite.config.js 中 outDir 为 ../internal/web/dist（相对 web/），即 /src/internal/web/dist
RUN npm run build

# ---------- 阶段 2：Go 二进制构建 ----------
FROM golang:1.27-alpine AS build
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux
# 先下载模块依赖（go.mod/go.sum 已锁定）
COPY go.mod go.sum ./
RUN go mod download
# 复制源码（.dockerignore 已排除 .tools、bin、data、web/node_modules 等）
COPY . .
# 用阶段 1 的真实前端产物覆盖占位页
COPY --from=web /src/internal/web/dist ./internal/web/dist
RUN go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /out/apivault ./cmd/apivault \
 && mkdir -p /out/data

# ---------- 阶段 3：运行时 ----------
FROM gcr.io/distroless/static-debian12:nonroot
# distroless static 自带 CA 证书与时区数据，不含 shell/curl，因此不定义 HEALTHCHECK；
# 探针请由容器外部或编排系统访问 /healthz、/readyz。
COPY --from=build /out/apivault /apivault
COPY --from=build --chown=65532:65532 /out/data /data

# 镜像内默认监听 0.0.0.0:8080，数据目录固定为 /data
ENV APIVAULT_LISTEN_ADDR=0.0.0.0:8080 \
    APIVAULT_DATA_DIR=/data \
    APIVAULT_DB_PATH=/data/apivault.db

EXPOSE 8080
VOLUME ["/data"]
# 使用 distroless 内置非 root 用户（uid/gid 65532）
USER nonroot:nonroot
ENTRYPOINT ["/apivault"]
CMD ["serve"]
