package analyzer

import (
    "context"
    "fmt"
    "strings"
    "time"
    
    "github.com/briandowns/spinner"
    "github.com/fatih/color"
    "k8s.io/api/rbac/v1"
    metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
    "k8s.io/client-go/kubernetes"
    securityclient "github.com/openshift/client-go/security/clientset/versioned"
    "KPatrol/pkg/config"
)

// Define colors for better readability
var (
    titleColor = color.New(color.FgCyan, color.Bold)
    headerColor = color.New(color.FgYellow, color.Bold)
    warningColor = color.New(color.FgRed, color.Bold)
    infoColor = color.New(color.FgWhite)
    separatorColor = color.New(color.FgBlue)
)

type Finding struct {
    SubjectType string
    Name        string
    Namespace   string
    Resources   []string
    Verbs       []string
    Impact      string
    RuleType    string // "RoleBinding" or "ClusterRoleBinding"
}

func AnalyzeClusterPermissions(k8sClient *kubernetes.Clientset, ocpClient *securityclient.Clientset, cfg *config.Config) {
    findings := make([]Finding, 0)
    
    s := spinner.New(spinner.CharSets[9], 100*time.Millisecond)
    s.Prefix = "Analyzing cluster permissions "
    s.Start()

    // Process OpenShift specific resources
    if ocpClient != nil {
        sccs, err := ocpClient.SecurityV1().SecurityContextConstraints().List(context.TODO(), metav1.ListOptions{})
        if err != nil {
            infoColor.Printf("\nInfo: OpenShift SecurityContextConstraints not available: %v\n", err)
        } else {
            for _, scc := range sccs.Items {
                infoColor.Printf("Found SCC: %s\n", scc.Name)
            }
        }
    }

    // Collect findings from role bindings
    rbFindings := processRoleBindings(k8sClient, cfg)
    findings = append(findings, rbFindings...)

    // Collect findings from cluster role bindings
    crbFindings := processClusterRoleBindings(k8sClient, cfg)
    findings = append(findings, crbFindings...)

    s.Stop()

    // Print summary
    printSummary(findings)
}

func processRoleBindings(client *kubernetes.Clientset, cfg *config.Config) []Finding {
    findings := make([]Finding, 0)
    roleBindings, err := client.RbacV1().RoleBindings("").List(context.TODO(), metav1.ListOptions{})
    if err != nil {
        fmt.Printf("Error getting role bindings: %v\n", err)
        return findings
    }

    for _, binding := range roleBindings.Items {
        role, err := client.RbacV1().Roles(binding.Namespace).Get(context.TODO(), binding.RoleRef.Name, metav1.GetOptions{})
        if err != nil {
            continue
        }

        for _, rule := range role.Rules {
            for _, perm := range cfg.SensitivePermissions {
                if isSensitive(rule, perm) {
                    for _, subject := range binding.Subjects {
                        if !isException(subject, binding.Namespace, rule, cfg) {
                            findings = append(findings, Finding{
                                SubjectType: subject.Kind,
                                Name:       subject.Name,
                                Namespace:  binding.Namespace,
                                Resources:  rule.Resources,
                                Verbs:      rule.Verbs,
                                Impact:     perm.Impact,
                                RuleType:   "RoleBinding",
                            })
                        }
                    }
                }
            }
        }
    }
    return findings
}

func processClusterRoleBindings(client *kubernetes.Clientset, cfg *config.Config) []Finding {
    findings := make([]Finding, 0)
    clusterRoleBindings, err := client.RbacV1().ClusterRoleBindings().List(context.TODO(), metav1.ListOptions{})
    if err != nil {
        fmt.Printf("Error getting cluster role bindings: %v\n", err)
        return findings
    }

    for _, binding := range clusterRoleBindings.Items {
        clusterRole, err := client.RbacV1().ClusterRoles().Get(context.TODO(), binding.RoleRef.Name, metav1.GetOptions{})
        if err != nil {
            continue
        }

        for _, rule := range clusterRole.Rules {
            for _, perm := range cfg.SensitivePermissions {
                if isSensitive(rule, perm) {
                    for _, subject := range binding.Subjects {
                        if !isException(subject, "", rule, cfg) {
                            findings = append(findings, Finding{
                                SubjectType: subject.Kind,
                                Name:       subject.Name,
                                Namespace:  "*",
                                Resources:  rule.Resources,
                                Verbs:      rule.Verbs,
                                Impact:     perm.Impact,
                                RuleType:   "ClusterRoleBinding",
                            })
                        }
                    }
                }
            }
        }
    }
    return findings
}

func printSummary(findings []Finding) {
    titleColor.Println("\n=== KPatrol Security Analysis Report ===\n")
    
    // Group findings by subject type
    groupedFindings := make(map[string][]Finding)
    for _, f := range findings {
        groupedFindings[f.SubjectType] = append(groupedFindings[f.SubjectType], f)
    }

    // Print statistics
    headerColor.Printf("Total Findings: %d\n", len(findings))
    headerColor.Printf("Unique Subject Types: %d\n\n", len(groupedFindings))

    // Print detailed findings by subject type
    for subjectType, typeFindings := range groupedFindings {
        titleColor.Printf("\n=== %s Permissions ===\n", subjectType)
        
        for _, f := range typeFindings {
            separatorColor.Println("\n" + strings.Repeat("-", 80))
            
            infoColor.Printf("Name: %s\n", f.Name)
            infoColor.Printf("Namespace: %s\n", f.Namespace)
            infoColor.Printf("Rule Type: %s\n", f.RuleType)
            infoColor.Printf("Resources: %v\n", f.Resources)
            infoColor.Printf("Permissions: %v\n", f.Verbs)
            warningColor.Printf("Impact: %s\n", f.Impact)
        }
    }

    // Print recommendations
    titleColor.Println("\n=== Recommendations ===")
    infoColor.Println("1. Review all cluster-wide permissions (*)")
    infoColor.Println("2. Implement least-privilege access")
    infoColor.Println("3. Regular audit of service account permissions")
    infoColor.Println("4. Use RBAC best practices")
}

func isSensitive(rule v1.PolicyRule, perm config.PermissionRule) bool {
    resourceMatch := len(perm.Resources) == 0 || intersects(perm.Resources, rule.Resources)
    verbMatch := len(perm.Verbs) == 0 || intersects(perm.Verbs, rule.Verbs)
    apiGroupMatch := len(perm.ApiGroups) == 0 || intersects(perm.ApiGroups, rule.APIGroups)
    
    return resourceMatch && verbMatch && apiGroupMatch
}

func isException(subject v1.Subject, namespace string, rule v1.PolicyRule, cfg *config.Config) bool {
    for _, perm := range cfg.SensitivePermissions {
        if contains(perm.Exceptions.Users, subject.Name) ||
           contains(perm.Exceptions.ServiceAccounts, subject.Name) ||
           contains(perm.Exceptions.Namespaces, namespace) ||
           intersects(perm.Exceptions.Resources, rule.Resources) ||
           intersects(perm.Exceptions.Actions, rule.Verbs) {
            return true
        }
    }
    return false
}

func contains(slice []string, s string) bool {
    for _, item := range slice {
        if strings.EqualFold(item, s) {
            return true
        }
    }
    return false
}

func intersects(slice1, slice2 []string) bool {
    for _, s1 := range slice1 {
        for _, s2 := range slice2 {
            if strings.EqualFold(s1, s2) {
                return true
            }
        }
    }
    return false
}

