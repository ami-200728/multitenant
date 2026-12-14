package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	DatabaseURL      string
	JWTSecret        string
	PlatformAdminKey string
	AccessTokenTTL   time.Duration
	RefreshTokenTTL  time.Duration
	DatabaseMaxConns int
	HTTPAddress      string
}

func Load() (Config, error) {
	cfg := Config{
		DatabaseURL:      os.Getenv("DATABASE_URL"),
		JWTSecret:        os.Getenv("JWT_SECRET"),
		PlatformAdminKey: os.Getenv("PLATFORM_ADMIN_KEY"),
		HTTPAddress:      envOr("HTTP_ADDRESS", ":8080"),
		AccessTokenTTL:   15 * time.Minute,
		RefreshTokenTTL:  30 * 24 * time.Hour,
		DatabaseMaxConns: 20,
	}
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}
	if len(cfg.JWTSecret) < 32 {
		return Config{}, fmt.Errorf("JWT_SECRET must be at least 32 characters")
	}
	if len(cfg.PlatformAdminKey) < 24 {
		return Config{}, fmt.Errorf("PLATFORM_ADMIN_KEY must be at least 24 characters")
	}
	if value := os.Getenv("ACCESS_TOKEN_TTL"); value != "" {
		duration, err := time.ParseDuration(value)
		if err != nil || duration <= 0 {
			return Config{}, fmt.Errorf("ACCESS_TOKEN_TTL must be a positive duration")
		}
		cfg.AccessTokenTTL = duration
	}
	if value := os.Getenv("REFRESH_TOKEN_TTL"); value != "" {
		duration, err := time.ParseDuration(value)
		if err != nil || duration <= 0 {
			return Config{}, fmt.Errorf("REFRESH_TOKEN_TTL must be a positive duration")
		}
		cfg.RefreshTokenTTL = duration
	}
	if value := os.Getenv("DATABASE_MAX_CONNS"); value != "" {
		count, err := strconv.Atoi(value)
		if err != nil || count < 1 {
			return Config{}, fmt.Errorf("DATABASE_MAX_CONNS must be a positive integer")
		}
		cfg.DatabaseMaxConns = count
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
