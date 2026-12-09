
import express from "express";
import multer from "multer";
import { parseLog } from "./parse-log.js";
import { runRules } from "./rules.js";
import { groupFindings } from "./group-findings.js";
import { db } from "./db.js";

const app = express();
const PORT = 4000;

// Allow requests from the Next.js frontend.
app.use((_req, res, next) => {
  res.header("Access-Control-Allow-Origin", "http://localhost:3000");
  next();
});

// Store uploaded files temporarily in memory.
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 1024 * 1024 }, // 1 MB
});

// Backend health check.
app.get("/health", (_req, res) => {
  res.send("backend:ok");
});

// Upload, analyze, and save an access log.
app.post("/uploads", (req, res) => {
  upload.single("file")(req, res, async (error) => {
    if (error) {
      const tooLarge =
        error instanceof multer.MulterError &&
        error.code === "LIMIT_FILE_SIZE";

      res.status(tooLarge ? 413 : 400).json({
        error: tooLarge
          ? "File exceeds 1 MB limit"
          : "File upload failed",
      });
      return;
    }

    const file = req.file;

    if (!file) {
      res.status(400).json({
        error: "No file provided",
      });
      return;
    }

    if (!/\.(log|txt)$/i.test(file.originalname)) {
      res.status(400).json({
        error: "Only .log and .txt files are allowed",
      });
      return;
    }

    try {
      console.log("Received:", file.originalname);

      // Step 1: Convert the uploaded file to text.
      const content = file.buffer.toString("utf-8");

      // Step 2: Parse the log entries.
      const { entries, unparsed } = parseLog(content);

      // Step 3: Detect suspicious activity.
      const alerts = runRules(entries);

      // Step 4: Group alerts into findings.
      const findings = groupFindings(alerts);

      // Step 5: Save the results to PostgreSQL.
      const client = await db.connect();
      let committed = false;

      try {
        await client.query("BEGIN");

        // Save upload metadata.
        const uploadResult = await client.query<{ id: string }>(
          `INSERT INTO uploads
            (filename, file_size, lines_parsed, lines_skipped)
           VALUES ($1, $2, $3, $4)
           RETURNING id`,
          [
            file.originalname,
            file.size,
            entries.length,
            unparsed.length,
          ]
        );

        const uploadId = uploadResult.rows[0]!.id;

        // Save each grouped finding.
        for (const finding of findings) {
          const findingResult = await client.query<{ id: string }>(
            `INSERT INTO findings
              (
                upload_id,
                finding_key,
                rule_id,
                severity,
                ip,
                start_time,
                end_time
              )
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING id`,
            [
              uploadId,
              finding.id,
              finding.rule,
              finding.severity,
              finding.ip,
              finding.startTime,
              finding.endTime,
            ]
          );

          const findingId = findingResult.rows[0]!.id;

          // Save the original evidence for each finding.
          for (const evidence of finding.evidence) {
            await client.query(
              `INSERT INTO evidence
                (
                  finding_id,
                  line_number,
                  raw_line,
                  event_time,
                  detail,
                  secondary_matches
                )
               VALUES ($1, $2, $3, $4, $5, $6)`,
              [
                findingId,
                evidence.line,
                evidence.raw,
                evidence.timestamp,
                evidence.detail,
                evidence.secondaryMatches,
              ]
            );
          }
        }

        await client.query("COMMIT");
        committed = true;

        console.log(
          `Saved upload ${uploadId}: ` +
            `${findings.length} findings`
        );

        // Step 6: Return the analysis to the frontend.
        res.json({
          message: "File analyzed successfully",
          uploadId,
          filename: file.originalname,
          size: file.size,
          linesParsed: entries.length,
          linesSkipped: unparsed.length,
          findings,
          alerts: alerts.map((alert) => ({
            line: alert.line,
            rule: alert.rule,
            name: alert.name,
            detail: alert.detail,
            raw: alert.entry.raw,
          })),
        });
      } catch (error) {
        // Roll back incomplete database changes.
        if (!committed) {
          try {
            await client.query("ROLLBACK");
          } catch (rollbackError) {
            console.error("Rollback failed:", rollbackError);
          }
        }

        throw error;
      } finally {
        // Always return the connection to the pool.
        client.release();
      }
    } catch (error) {
      console.error("Analysis or database error:", error);

      if (!res.headersSent) {
        res.status(500).json({
          error: "Could not complete analysis",
        });
      }
    }
  });
});

app.listen(PORT, () => {
  console.log(`Backend running at http://localhost:${PORT}`);
});
