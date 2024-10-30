package main

import (
	"fmt"
	"log"
	"os"

	"KPatrol/pkg/analyzer"
	"KPatrol/pkg/client"
	"KPatrol/pkg/config"
)

func main() {
	// Get config file path from command line arguments
	if len(os.Args) != 2 {
		fmt.Println("Usage: kpatrol <config-file>")
		os.Exit(1)
	}
	configFile := os.Args[1]

	// Load configuration
	cfg, err := config.LoadConfig(configFile)
	if err != nil {
		log.Fatalf("Error loading config: %v", err)
	}

	// Setup the Kubernetes and OpenShift clients
	k8sClient, ocpClient, err := client.GetClientset()
	if err != nil {
		log.Fatalf("Error setting up clients: %v", err)
	}

	// For now, only pass the k8s client
	analyzer.AnalyzeClusterPermissions(k8sClient, ocpClient, cfg)
}

