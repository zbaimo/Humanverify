FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
COPY static ./static
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /hv .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /hv /hv
ENV HV_ADDR=:8080
EXPOSE 8080
ENTRYPOINT ["/hv"]
