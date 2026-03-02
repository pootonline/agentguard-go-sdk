package agentguard

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Client struct {
	APIURL     string
	KeyID      string
	PrivateKey *rsa.PrivateKey
	AgentID    string
	HTTPClient *http.Client
}

type AgentGuardError struct {
	StatusCode int
	Message    string
}

func (e *AgentGuardError) Error() string {
	return fmt.Sprintf("AgentGuard API Error %d: %s", e.StatusCode, e.Message)
}

func NewClient(apiURL, keyID, privateKeyPEM, agentID string) (*Client, error) {
	if apiURL == "" {
		apiURL = os.Getenv("AGENTGUARD_API_URL")
		if apiURL == "" {
			apiURL = "https://agentguard.app"
		}
	}
	if keyID == "" {
		keyID = os.Getenv("AGENTGUARD_KEY_ID")
	}
	if privateKeyPEM == "" {
		privateKeyPEM = os.Getenv("AGENTGUARD_PRIVATE_KEY")
	}
	if agentID == "" {
		agentID = os.Getenv("AGENTGUARD_AGENT_ID")
	}

	if keyID == "" || privateKeyPEM == "" || agentID == "" {
		return nil, fmt.Errorf("keyID, privateKeyPEM, and agentID are required")
	}

	privateKey, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(privateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	return &Client{
		APIURL:     apiURL,
		KeyID:      keyID,
		PrivateKey: privateKey,
		AgentID:    agentID,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (c *Client) generateJWT(action string) (string, error) {
	claims := jwt.MapClaims{
		"iss":    c.KeyID,
		"sub":    c.AgentID,
		"aud":    c.APIURL,
		"iat":    time.Now().Unix(),
		"exp":    time.Now().Add(5 * time.Minute).Unix(),
		"action": action,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	return token.SignedString(c.PrivateKey)
}

func (c *Client) Authorize(action string, context map[string]interface{}) (map[string]interface{}, error) {
	token, err := c.generateJWT(action)
	if err != nil {
		return nil, err
	}

	payload := map[string]interface{}{
		"action":  action,
		"context": context,
	}
	payloadBytes, _ := json.Marshal(payload)

	var resp *http.Response
	// Exponential backoff retry logic for 429 and 5xx
	maxRetries := 3
	backoff := 1 * time.Second

	for i := 0; i <= maxRetries; i++ {
		req, _ := http.NewRequest("POST", c.APIURL+"/api/v1/authorize", bytes.NewBuffer(payloadBytes))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")

		resp, err = c.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode == 200 {
			break
		}

		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			if i == maxRetries {
				break
			}
			resp.Body.Close()
			time.Sleep(backoff)
			backoff *= 2
			continue
		}
		break
	}
	defer resp.Body.Close()

	if resp.StatusCode == 200 {
		var result map[string]interface{}
		json.NewDecoder(resp.Body).Decode(&result)
		return result, nil
	}

	return nil, c.handleError(resp)
}

func (c *Client) handleError(resp *http.Response) error {
	body, _ := ioutil.ReadAll(resp.Body)
	var errorResp map[string]interface{}
	json.Unmarshal(body, &errorResp)

	msg := string(body)
	if errMsg, ok := errorResp["error"].(string); ok {
		msg = errMsg
	}

	if resp.StatusCode == 402 {
		return fmt.Errorf("balance exhausted: %s", msg)
	}
	if resp.StatusCode == 403 {
		return fmt.Errorf("agent terminated or unauthorized: %s", msg)
	}

	return &AgentGuardError{StatusCode: resp.StatusCode, Message: msg}
}
