FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /api .

# Só o binário, sem shell nem sistema, e sem usuário root
FROM scratch
COPY --from=build /api /api
USER 65534:65534
ENTRYPOINT ["/api"]
