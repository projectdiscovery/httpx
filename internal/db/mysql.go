package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	_ "github.com/go-sql-driver/mysql"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/httpx/runner"
)

func quoteIdentifier(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

func init() {
	Register(MySQL, newMySQLDatabase)
}

type mysqlDatabase struct {
	cfg *Config
	db  *sql.DB
}

func newMySQLDatabase(cfg *Config) (Database, error) {
	return &mysqlDatabase{cfg: cfg}, nil
}

func (m *mysqlDatabase) Connect(ctx context.Context) error {
	db, err := sql.Open("mysql", m.cfg.ConnectionString)
	if err != nil {
		return fmt.Errorf("failed to open MySQL connection: %w", err)
	}

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("failed to ping MySQL: %w", err)
	}

	m.db = db
	return nil
}

func (m *mysqlDatabase) Close() error {
	if m.db != nil {
		return m.db.Close()
	}
	return nil
}

func (m *mysqlDatabase) EnsureSchema(ctx context.Context) error {
	tableName := quoteIdentifier(m.cfg.TableName)
	schema := fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS %s (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,

			-- Basic info
			timestamp DATETIME(6),
			url TEXT,
			input TEXT,
			host VARCHAR(255),
			port VARCHAR(10),
			scheme VARCHAR(10),
			path TEXT,
			method VARCHAR(10),
			final_url TEXT,

			-- Response data
			status_code INT,
			content_length BIGINT,
			content_type VARCHAR(255),
			title TEXT,
			generator TEXT,
			webserver VARCHAR(255),
			response_time VARCHAR(50),
			location TEXT,
			body LONGTEXT,
			body_preview TEXT,
			raw_header LONGTEXT,
			request LONGTEXT,

			-- Network info
			host_ip VARCHAR(45),
			a JSON,
			aaaa JSON,
			cname JSON,
			resolvers JSON,
			body_fqdn JSON,
			body_domains JSON,
			sni TEXT,

			-- Technology detection
			tech JSON,

			-- Hashes and fingerprints
			hash JSON,
			favicon VARCHAR(100),
			favicon_md5 VARCHAR(32),
			favicon_path TEXT,
			favicon_url TEXT,
			jarm_hash VARCHAR(62),

			-- CDN info
			cdn BOOLEAN,
			cdn_name VARCHAR(100),
			cdn_type VARCHAR(50),

			-- ASN info
			asn JSON,

			-- TLS data
			tls JSON,

			-- CSP data
			csp JSON,

			-- Status flags
			failed BOOLEAN,
			error TEXT,
			websocket BOOLEAN,
			http2 BOOLEAN,
			pipeline BOOLEAN,
			vhost BOOLEAN,

			-- Metrics
			words INT,
			`+"`lines`"+` INT,

			-- Headers and extracts
			header JSON,
			extracts JSON,
			extract_regex JSON,

			-- Chain data
			chain JSON,
			chain_status_codes JSON,

			-- Headless/Screenshot
			headless_body LONGTEXT,
			screenshot_bytes LONGBLOB,
			screenshot_path TEXT,
			screenshot_path_rel TEXT,
			stored_response_path TEXT,

			-- Knowledge base
			knowledgebase JSON,

			-- Link requests
			link_request JSON,

			-- Trace
			trace JSON,

			-- CPE (Common Platform Enumeration)
			cpe JSON,

			-- WordPress plugins and themes
			wordpress JSON,

			INDEX idx_timestamp (timestamp),
			INDEX idx_url (url(255)),
			INDEX idx_host (host),
			INDEX idx_status_code (status_code)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
	`, tableName)

	_, err := m.db.ExecContext(ctx, schema)
	if err != nil {
		return fmt.Errorf("failed to create schema: %w", err)
	}

	// Back-compat for databases whose schema was created before CPE support.
	// New installs already get this column via the CREATE TABLE above; this
	// path only matters for in-place upgrades.
	// TODO: replace these ad-hoc ensureColumn calls with a proper migration
	// framework (e.g. golang-migrate / goose) once more schema changes accumulate.
	if err := m.ensureColumn(ctx, "cpe", "JSON"); err != nil {
		return fmt.Errorf("failed to ensure cpe column: %w", err)
	}
	if err := m.ensureColumn(ctx, "generator", "TEXT"); err != nil {
		return fmt.Errorf("failed to ensure generator column: %w", err)
	}
	if err := m.ensureColumn(ctx, "wordpress", "JSON"); err != nil {
		return fmt.Errorf("failed to ensure wordpress column: %w", err)
	}

	// Tables created before content_length was a BIGINT reject any length
	// above 2 GiB, and that one row fails the whole batch.
	if err := m.widenContentLength(ctx); err != nil {
		return fmt.Errorf("failed to widen content_length column: %w", err)
	}

	return nil
}

func (m *mysqlDatabase) widenContentLength(ctx context.Context) error {
	var dataType string
	err := m.db.QueryRowContext(ctx,
		`SELECT data_type FROM information_schema.columns
		 WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'content_length'`,
		m.cfg.TableName,
	).Scan(&dataType)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !strings.EqualFold(dataType, "int") {
		return nil
	}
	// MODIFY COLUMN resets whatever is not repeated, so keep NOT NULL and DEFAULT.
	var attrs sql.NullString
	err = m.db.QueryRowContext(ctx,
		`SELECT CONCAT(IF(is_nullable = 'NO', ' NOT NULL', ''),
		        IF(column_default IS NULL, '', CONCAT(' DEFAULT ', QUOTE(column_default))))
		 FROM information_schema.columns
		 WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'content_length'`,
		m.cfg.TableName,
	).Scan(&attrs)
	if err != nil {
		return err
	}
	_, err = m.db.ExecContext(ctx,
		fmt.Sprintf("ALTER TABLE %s MODIFY COLUMN content_length BIGINT%s", quoteIdentifier(m.cfg.TableName), attrs.String),
	)
	if err != nil && ctx.Err() == nil {
		// Without the ALTER right the old column stays, and results up to 2 GiB are still stored.
		gologger.Warning().Msgf("Could not widen content_length in table %s, results above 2 GiB will fail to store: %v", m.cfg.TableName, err)
		return nil
	}
	return err
}

func (m *mysqlDatabase) ensureColumn(ctx context.Context, column, definition string) error {
	var count int
	err := m.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM information_schema.columns
		 WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`,
		m.cfg.TableName, column,
	).Scan(&count)
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	_, err = m.db.ExecContext(ctx,
		fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s",
			quoteIdentifier(m.cfg.TableName), quoteIdentifier(column), definition),
	)
	return err
}

func (m *mysqlDatabase) InsertBatch(ctx context.Context, results []runner.Result) error {
	if len(results) == 0 {
		return nil
	}

	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	// Use quoteIdentifier to safely quote table name to prevent SQL injection
	tableName := quoteIdentifier(m.cfg.TableName)
	query := fmt.Sprintf(`
		INSERT INTO %s (
			timestamp, url, input, host, port, scheme, path, method, final_url,
			status_code, content_length, content_type, title, generator, webserver, response_time,
			location, body, body_preview, raw_header, request,
			host_ip, a, aaaa, cname, resolvers, body_fqdn, body_domains, sni,
			tech, hash, favicon, favicon_md5, favicon_path, favicon_url, jarm_hash,
			cdn, cdn_name, cdn_type, asn, tls, csp,
			failed, error, websocket, http2, pipeline, vhost,
			words, `+"`lines`"+`, header, extracts, extract_regex,
			chain, chain_status_codes,
			headless_body, screenshot_bytes, screenshot_path, screenshot_path_rel, stored_response_path,
			knowledgebase, link_request, trace,
			cpe, wordpress
		) VALUES (
			?, ?, ?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?,
			?, ?
		)`, tableName)

	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return fmt.Errorf("failed to prepare statement: %w", err)
	}
	defer func() {
		_ = stmt.Close()
	}()

	for _, r := range results {
		aJSON, _ := json.Marshal(r.A)
		aaaaJSON, _ := json.Marshal(r.AAAA)
		cnameJSON, _ := json.Marshal(r.CNAMEs)
		resolversJSON, _ := json.Marshal(r.Resolvers)
		fqdnJSON, _ := json.Marshal(r.Fqdns)
		domainsJSON, _ := json.Marshal(r.Domains)
		techJSON, _ := json.Marshal(r.Technologies)
		hashJSON, _ := json.Marshal(r.Hashes)
		asnJSON, _ := json.Marshal(r.ASN)
		tlsJSON, _ := json.Marshal(r.TLSData)
		cspJSON, _ := json.Marshal(r.CSPData)
		headerJSON, _ := json.Marshal(r.ResponseHeaders)
		extractsJSON, _ := json.Marshal(r.Extracts)
		extractRegexJSON, _ := json.Marshal(r.ExtractRegex)
		chainJSON, _ := json.Marshal(r.Chain)
		chainStatusJSON, _ := json.Marshal(r.ChainStatusCodes)
		kbJSON, _ := json.Marshal(r.KnowledgeBase)
		linkReqJSON, _ := json.Marshal(r.LinkRequest)
		traceJSON, _ := json.Marshal(r.Trace)
		cpeJSON, _ := json.Marshal(r.CPE)
		wordpressJSON, _ := json.Marshal(r.WordPress)

		_, err = stmt.ExecContext(ctx,
			r.Timestamp, r.URL, r.Input, r.Host, r.Port, r.Scheme, r.Path, r.Method, r.FinalURL,
			r.StatusCode, r.ContentLength, r.ContentType, r.Title, r.Generator, r.WebServer, r.ResponseTime,
			r.Location, r.ResponseBody, r.BodyPreview, r.RawHeaders, r.Request,
			r.HostIP, aJSON, aaaaJSON, cnameJSON, resolversJSON, fqdnJSON, domainsJSON, r.SNI,
			techJSON, hashJSON, r.FavIconMMH3, r.FavIconMD5, r.FaviconPath, r.FaviconURL, r.JarmHash,
			r.CDN, r.CDNName, r.CDNType, asnJSON, tlsJSON, cspJSON,
			r.Failed, r.Error, r.WebSocket, r.HTTP2, r.Pipeline, r.VHost,
			r.Words, r.Lines, headerJSON, extractsJSON, extractRegexJSON,
			chainJSON, chainStatusJSON,
			r.HeadlessBody, r.ScreenshotBytes, r.ScreenshotPath, r.ScreenshotPathRel, r.StoredResponsePath,
			kbJSON, linkReqJSON, traceJSON,
			cpeJSON, wordpressJSON,
		)
		if err != nil {
			return fmt.Errorf("failed to insert result: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}

func (m *mysqlDatabase) Type() DatabaseType {
	return MySQL
}
