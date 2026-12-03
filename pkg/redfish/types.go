// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package redfish

// ComponentIntegrity is the subset of the Redfish ComponentIntegrity resource this client reads.
// gofish's ComponentIntegrity keeps the TPMGetSignedMeasurements action target unexported.
type ComponentIntegrity struct {
	Type               string `json:"ComponentIntegrityType"`
	TargetComponentURI string `json:"TargetComponentURI"`
	// Actions carries the URIs the BMC advertises. The action name is vendor-chosen, so it is
	// read from here rather than assembled from the member id.
	Actions struct {
		TPMGetSignedMeasurements struct {
			Target string `json:"target"`
		} `json:"#ComponentIntegrity.TPMGetSignedMeasurements"`
	} `json:"Actions"`
}
