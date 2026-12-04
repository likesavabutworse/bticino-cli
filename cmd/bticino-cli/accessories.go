package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	serviceAccessoryInformation = "3E"
	serviceLightbulb            = "43"
	serviceWindowCovering       = "8C"

	charName             = "23"
	charModel            = "21"
	charFirmwareRevision = "52"
	charOn               = "25"
	charTargetPosition   = "7C"
	charCurrentPosition  = "6D"

	kindLight = "light"
	kindBlind = "blind"

	contentTypeJSON = "application/hap+json"
	appleUUIDSuffix = "-0000-1000-8000-0026BB765291"
)

type HAPAccessory struct {
	AID      int          `json:"aid"`
	Services []HAPService `json:"services"`
}

type HAPService struct {
	Type            string              `json:"type"`
	Characteristics []HAPCharacteristic `json:"characteristics"`
}

type HAPCharacteristic struct {
	Type  string          `json:"type"`
	IID   int             `json:"iid"`
	Perms []string        `json:"perms"`
	Value json.RawMessage `json:"value"`
}

// Device is a controllable light or blind as reported by the gateway.
type Device struct {
	Kind     string
	AID      int
	IID      int
	Name     string
	Model    string
	Firmware string
	On       *bool
	Current  *int
	Target   *int
}

// shortType reduces Apple's UUIDs to their short form; accessories may send
// either "43" or the full 36-character UUID.
func shortType(uuid string) string {
	uuid = strings.ToUpper(uuid)
	if base, ok := strings.CutSuffix(uuid, appleUUIDSuffix); ok {
		uuid = base
	}
	return strings.TrimLeft(uuid, "0")
}

func (c *hapClient) devices() ([]Device, error) {
	status, body, err := c.request("GET", "/accessories", "", nil)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, fmt.Errorf("/accessories: HTTP status %d", status)
	}
	return parseDevices(body)
}

func parseDevices(body []byte) ([]Device, error) {
	var response struct {
		Accessories []HAPAccessory `json:"accessories"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("parse accessories: %w", err)
	}
	var devices []Device
	for _, accessory := range response.Accessories {
		info := map[string]string{}
		for _, service := range accessory.Services {
			if shortType(service.Type) != serviceAccessoryInformation {
				continue
			}
			for _, c := range service.Characteristics {
				info[shortType(c.Type)] = stringValue(c.Value)
			}
		}
		for _, service := range accessory.Services {
			chars := map[string]HAPCharacteristic{}
			for _, c := range service.Characteristics {
				chars[shortType(c.Type)] = c
			}
			var kind, control string
			switch shortType(service.Type) {
			case serviceLightbulb:
				kind, control = kindLight, charOn
			case serviceWindowCovering:
				kind, control = kindBlind, charTargetPosition
			default:
				continue
			}
			char, ok := chars[control]
			if !ok || !writable(char) {
				continue
			}
			device := Device{
				Kind:     kind,
				AID:      accessory.AID,
				IID:      char.IID,
				Name:     info[charName],
				Model:    info[charModel],
				Firmware: info[charFirmwareRevision],
			}
			if device.Name == "" {
				device.Name = stringValue(chars[charName].Value)
			}
			if kind == kindLight {
				device.On = boolValue(char.Value)
			} else {
				device.Target = intValue(char.Value)
				device.Current = intValue(chars[charCurrentPosition].Value)
			}
			devices = append(devices, device)
		}
	}
	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Kind != devices[j].Kind {
			return devices[i].Kind < devices[j].Kind
		}
		return devices[i].AID < devices[j].AID
	})
	return devices, nil
}

func (c *hapClient) writeCharacteristic(aid, iid int, value any) error {
	body, err := json.Marshal(map[string]any{
		"characteristics": []map[string]any{{"aid": aid, "iid": iid, "value": value}},
	})
	if err != nil {
		return err
	}
	status, respBody, err := c.request("PUT", "/characteristics", contentTypeJSON, body)
	if err != nil {
		return err
	}
	return writeResult(status, respBody)
}

// A successful write is 204 with no body. Failures arrive as 207 or 4xx with a
// per-characteristic HAP status.
func writeResult(status int, body []byte) error {
	if status == 204 {
		return nil
	}
	var response struct {
		Status          int `json:"status"`
		Characteristics []struct {
			Status int `json:"status"`
		} `json:"characteristics"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		if status == 200 && len(body) == 0 {
			return nil
		}
		return fmt.Errorf("write failed: HTTP status %d", status)
	}
	codes := []int{response.Status}
	for _, c := range response.Characteristics {
		codes = append(codes, c.Status)
	}
	for _, code := range codes {
		if code != 0 {
			return fmt.Errorf("write rejected: HAP status %d", code)
		}
	}
	if status < 200 || status >= 300 {
		return errors.New("write failed without a HAP status")
	}
	return nil
}

func writable(c HAPCharacteristic) bool {
	for _, perm := range c.Perms {
		if perm == "pw" {
			return true
		}
	}
	return false
}

func stringValue(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return s
}

// HAP allows booleans to be sent as 0 or 1.
func boolValue(raw json.RawMessage) *bool {
	var value bool
	switch string(raw) {
	case "true", "1":
		value = true
	case "false", "0":
		value = false
	default:
		return nil
	}
	return &value
}

func intValue(raw json.RawMessage) *int {
	var i *int
	if err := json.Unmarshal(raw, &i); err != nil {
		return nil
	}
	return i
}
