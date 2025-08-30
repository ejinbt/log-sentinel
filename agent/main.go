package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"regexp"
	"time"

	"github.com/hpcloud/tail"
)

// Alert represents an data structure for a log alert
// we can use json tags to contorl the format
type Alert struct {
	Timestamp string `json:"timestamp"`
	Hostname  string `json:"hostname"`
	LogFile   string `json:"log_file"`
	Pattern   string `json:"pattern"`
	LogLine   string `json:"log_line"`
}

func main() {
	//--- configuration via command-line flags --
	logFilePath := flag.String("file", "/var/log/syslog", "Path to the log file to monitor")
	serverURL := flag.String("server", "https://localhost:8000/api/v1/alert", "URL of the sentinel server API")
	flag.Parse()

	hostname, err := os.Hostname()
	if err != nil {
		log.Fatalf("Could not get hostname: %v", err)
	}

	log.Printf("Starting log sentinel agent on host %s", hostname)
	log.Printf("Monitoring log file: %s", *logFilePath)

	// --- Tailing Configuration ---
	t, err := tail.TailFile(*logFilePath, tail.Config{
		Follow:    true,                                           // Keep watching the file for new lines
		ReOpen:    true,                                           // Re-open the file if it's rotated
		MustExist: true,                                           // Fail if the log file doesn't exist
		Location:  &tail.SeekInfo{Offset: 0, Whence: os.SEEK_END}, // Start from the end of the file
	})
	if err != nil {
		log.Fatalf("Error starting to tail file: %v", err)
	}

	// --- Regex for suspicious patterns (SSH failed login) ---
	// This is a simple example. You can make it an array of patterns.
	failedSSHPattern := regexp.MustCompile(`Failed password for (invalid user )?(\S+) from (\S+)`)

	// --- Read from the tail channel ---
	for line := range t.Lines {
		if failedSSHPattern.MatchString(line.Text) {
			log.Printf("!!! Pattern Matched: %s", line.Text)

			alert := Alert{
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Hostname:  hostname,
				LogFile:   *logFilePath,
				Pattern:   "Failed SSH Login",
				LogLine:   line.Text,
			}

			sendAlert(alert, *serverURL)
		}
	}
}

func sendAlert(alert Alert, serverURL string) {
	jsonData, err := json.Marshal(alert)
	if err != nil {
		log.Printf("Error marshalling JSON : %v", err)
		return
	}

	req, err := http.NewRequest("POST", serverURL, bytes.NewBuffer(jsonData))
	if err != nil {
		log.Printf("Error creating HTTP request: %v", err)
		return
	}

	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("Error sending alert to server: %v", err)
		return
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("Server returned non-200 status: %v", resp.Status)
	} else {
		log.Printf("Alert succesfully sent to server.")
	}
}
