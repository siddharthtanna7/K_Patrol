package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"path/filepath"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	rbacv1 "k8s.io/api/rbac/v1"
)

type SubjectPermissions struct {
	SubjectType string   `json:"subject_type"`
	SubjectName string   `json:"subject_name"`
	Namespace   string   `json:"namespace"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
}

type Config struct {
	outputFormat string
	namespaces   []string
	pageSize     int64
	workers      int
	timeout      time.Duration
	isFirstRun   bool
}

const htmlTemplate = `
<!DOCTYPE html>
<html>
<head>
    <title>OpenShift IAM Review</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: #f8f9fa;
            color: #333;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
        }

        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        /* Header */
        .header {
            text-align: center;
            margin-bottom: 2rem;
            padding-bottom: 1rem;
            border-bottom: 2px solid #e9ecef;
        }

        .header h1 {
            color: #2c3e50;
            font-size: 2rem;
            margin: 0;
            font-weight: 600;
        }

        /* Stats Cards */
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }

        .stat-card {
            background: white;
            padding: 1.5rem;
            border-radius: 8px;
            border: 1px solid #dee2e6;
            text-align: center;
        }

        .stat-value {
            font-size: 2rem;
            font-weight: 600;
            color: #2c3e50;
        }

        .stat-label {
            color: #6c757d;
            margin-top: 0.5rem;
        }

        /* Fix filter layout */
        .filters {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 24px;  /* Increased from previous value */
            margin: 20px 0;
            padding: 16px;  /* Added padding around the filters section */
        }

        .filter-input {
            width: 100%;
            padding: 8px 12px;
            border: 1px solid #dee2e6;
            border-radius: 4px;
            font-size: 14px;
        }

        /* Optional: Add a subtle hover effect */
        .filter-input:hover {
            border-color: #ced4da;
        }

        /* Optional: Add focus state */
        .filter-input:focus {
            outline: none;
            border-color: #86b7fe;
            box-shadow: 0 0 0 2px rgba(13,110,253,.25);
        }

        /* Fix permissions display */
        td:last-child {
            max-width: 400px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        td:last-child:hover {
            white-space: normal;
            overflow: visible;
        }

        /* Fix dropdown */
        .preset-dropdown {
            position: relative;
            display: inline-block;
            margin-right: 20px;
        }

        .dropdown-content {
            display: none;
            position: absolute;
            background-color: #fff;
            min-width: 250px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.2);
            border-radius: 4px;
            z-index: 1000;
        }

        .dropdown-content a {
            color: #333;
            padding: 12px 16px;
            text-decoration: none;
            display: block;
        }

        .dropdown-content a:hover {
            background-color: #f8f9fa;
        }

        /* Fix permission tags */
        .permission-tag {
            display: inline-block;
            padding: 2px 6px;
            margin: 1px;
            border-radius: 3px;
            font-size: 12px;
            white-space: nowrap;
        }

        /* Preset styles */
        .preset-dropdown {
            position: relative;
            display: inline-block;
            margin-bottom: 16px;
        }

        .active-preset {
            display: none;
            align-items: center;
            gap: 8px;
            margin-top: 8px;
            padding: 8px 12px;
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 4px;
        }

        .preset-clear {
            background: none;
            border: none;
            color: #dc3545;
            cursor: pointer;
            font-size: 16px;
            padding: 0 4px;
        }

        .preset-clear:hover {
            color: #bd2130;
        }

        /* Table */
        table {
            width: 100%;
            border-collapse: separate;
            border-spacing: 0;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            overflow: hidden;
        }

        th {
            background: #f8f9fa;
            padding: 1rem;
            text-align: left;
            font-weight: 600;
            color: #495057;
            border-bottom: 2px solid #dee2e6;
        }

        td {
            padding: 1rem;
            border-bottom: 1px solid #dee2e6;
        }

        tr:hover {
            background: #f8f9fa;
        }

        /* Permission Tags */
        .permission-tag {
            display: inline-block;
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            font-size: 0.875rem;
            margin: 0.125rem;
            color: white;
            font-weight: 500;
            white-space: nowrap;
        }

        .permission-tag.get { background: #28a745; }
        .permission-tag.list { background: #17a2b8; }
        .permission-tag.watch { background: #6f42c1; }
        .permission-tag.create { background: #fd7e14; }
        .permission-tag.update { background: #ffc107; }
        .permission-tag.delete { background: #dc3545; }
        .permission-tag.patch { background: #20c997; }
        .permission-tag.* { background: #dc3545; }

        /* Add styles for the active preset indicator */
        .active-preset {
            display: none;
            align-items: center;
            gap: 8px;
            padding: 8px 12px;
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 4px;
            margin-top: 8px;
        }

        .preset-clear {
            background: none;
            border: none;
            color: #dc3545;
            cursor: pointer;
            padding: 4px 8px;
            font-size: 1.1em;
            border-radius: 4px;
        }

        .preset-clear:hover {
            background: #fee2e2;
        }

        /* Add styles for the permissions cell */
        td:last-child {
            max-width: 500px;
            overflow-x: auto;
            white-space: normal;
            line-height: 2;
        }

        /* Add the preset dropdown styles here */
        .advanced-filters {
            display: flex;
            align-items: center;
            gap: 15px;
            margin: 20px 0;
        }

        .preset-dropdown {
            position: relative;
            display: inline-block;
        }

        .dropdown-trigger {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 8px 16px;
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 4px;
            cursor: pointer;
            font-size: 0.9em;
            color: #495057;
            transition: all 0.2s ease;
        }

        .dropdown-trigger:hover {
            background: #e9ecef;
        }

        .dropdown-content {
            display: none;
            position: absolute;
            top: 100%;
            left: 0;
            min-width: 280px;
            background: white;
            border-radius: 8px;
            box-shadow: 0 4px 12px rgba(0,0,0,0.15);
            z-index: 1000;
            padding: 8px;
            margin-top: 4px;
        }

        /* Remove hover behavior */
        .preset-dropdown:hover .dropdown-content {
            display: none;
        }

        .dropdown-section {
            padding: 8px;
        }

        .section-header {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 8px;
            font-weight: 600;
            color: #495057;
            border-bottom: 1px solid #e9ecef;
            margin-bottom: 4px;
        }

        .dropdown-content a {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 6px 12px;
            color: #495057;
            text-decoration: none;
            font-size: 0.9em;
            border-radius: 4px;
        }

        .dropdown-content a:hover {
            background: #f8f9fa;
        }

        .risk-indicator {
            width: 8px;
            height: 8px;
            border-radius: 50%;
        }

        .risk-indicator.high {
            background: #dc3545;
        }

        .active-preset {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 6px 12px;
            background: #e9ecef;
            border-radius: 4px;
            font-size: 0.9em;
        }

        .permissions-cell {
            max-width: 500px;
            padding: 8px !important;
        }

        .permission-group {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 4px;
            margin-bottom: 4px;
        }

        .group-label {
            font-weight: 500;
            color: #666;
            font-size: 0.9em;
            min-width: 60px;
        }

        .permission-tag {
            display: inline-block;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 12px;
            color: white;
            white-space: nowrap;
        }

        td:last-child {
            white-space: normal;
        }

        .permissions-wrapper {
            position: relative;
        }

        .permissions-toggle {
            background: #fff;
            border: 1px solid #dee2e6;
            padding: 4px 8px;
            border-radius: 4px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 6px;
        }

        .permission-count {
            background: #f8f9fa;
            padding: 2px 6px;
            border-radius: 10px;
            font-size: 12px;
            color: #666;
        }

        .permissions-content {
            margin-top: 8px;
            display: flex;
            flex-wrap: wrap;
            gap: 4px;
        }

        .permission-tag {
            display: inline-block;
            padding: 2px 6px;
            border-radius: 3px;
            font-size: 12px;
            color: white;
            white-space: nowrap;
        }

        .permissions-cell {
            position: relative;
        }

        .permissions-button {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 4px 12px;
            background: white;
            border: 1px solid #dee2e6;
            border-radius: 4px;
            cursor: pointer;
            font-size: 14px;
        }

        .permissions-count {
            background: #f8f9fa;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 12px;
            color: #666;
        }

        .permissions-list {
            margin-top: 8px;
            display: none;
            flex-direction: column;
            gap: 8px;
            background: white;
            padding: 8px;
            border-radius: 4px;
            border: 1px solid #dee2e6;
        }

        .permission-group {
            display: flex;
            flex-direction: column;
            gap: 4px;
        }

        .group-label {
            font-weight: 500;
            font-size: 12px;
            color: #666;
            text-transform: uppercase;
        }

        .group-permissions {
            display: flex;
            flex-wrap: wrap;
            gap: 4px;
        }

        /* Update dropdown styles */
        .preset-dropdown {
            position: relative;
            display: inline-block;
            margin-bottom: 16px;
        }

        .dropdown-trigger {
            padding: 8px 16px;
            background: white;
            border: 1px solid #dee2e6;
            border-radius: 4px;
            cursor: pointer;
            font-size: 14px;
        }

        .dropdown-content {
            display: none;
            position: absolute;
            top: 100%;
            left: 0;
            background: white;
            min-width: 280px;
            border: 1px solid #dee2e6;
            border-radius: 4px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
            z-index: 1000;
        }

        .dropdown-section {
            padding: 8px 0;
        }

        .section-header {
            padding: 8px 16px;
            color: #666;
            font-size: 12px;
            font-weight: 600;
            text-transform: uppercase;
        }

        .dropdown-content a {
            display: block;
            padding: 8px 16px;
            color: #333;
            text-decoration: none;
            font-size: 14px;
        }

        .dropdown-content a:hover {
            background: #f8f9fa;
        }

        .border-top {
            border-top: 1px solid #dee2e6;
        }

        .reset-link {
            color: #dc3545 !important;
            font-weight: 500;
        }

        .reset-link:hover {
            background: #fff5f5 !important;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>OpenShift IAM Review</h1>
        </div>

        <!-- Stats Cards -->
        <div class="stats">
            <div class="stat-card">
                <div class="stat-value" id="total-subjects">0</div>
                <div class="stat-label">Total Subjects</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="total-namespaces">0</div>
                <div class="stat-label">Namespaces</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="admin-count">0</div>
                <div class="stat-label">Admin Permissions</div>
            </div>
        </div>

        <!-- Update the Security Presets dropdown section -->
        <div class="preset-dropdown">
            <button class="dropdown-trigger" onclick="toggleDropdown()">
                Security Presets ▼
            </button>
            <div id="presetDropdown" class="dropdown-content">
                <div class="dropdown-section">
                    <div class="section-header">Critical Access Patterns</div>
                    <a href="#" onclick="filterByPreset('*:*', '', 'Cluster Administrator Access')">Cluster Administrator Access</a>
                    <a href="#" onclick="filterByPreset('delete', 'namespace', 'Namespace Deletion Access')">Namespace Deletion Access</a>
                    <a href="#" onclick="filterByPreset('', 'secrets', 'Secret Access Management')">Secret Access Management</a>
                </div>
                <div class="dropdown-section">
                    <div class="section-header">Resource Management</div>
                    <a href="#" onclick="filterByPreset('', 'virtualmachine', 'VirtualMachine Management')">VirtualMachine Management</a>
                    <a href="#" onclick="filterByPreset('', 'networkattachmentdefinition', 'Network Attachment Access')">Network Attachment Access</a>
                    <a href="#" onclick="filterByPreset('', 'persistentvolume', 'Storage Management')">Storage Management (PV/PVC)</a>
                </div>
                <div class="dropdown-section border-top">
                    <a href="#" onclick="resetFilters()" class="reset-link">Reset All Filters</a>
                </div>
            </div>
        </div>

        <!-- Fixed Filters -->
        <div class="filters">
            <div class="filter-group">
                <label for="type-filter">Subject Type</label>
                <input type="text" id="type-filter" class="filter-input" placeholder="Filter by type...">
            </div>
            <div class="filter-group">
                <label for="name-filter">Name</label>
                <input type="text" id="name-filter" class="filter-input" placeholder="Filter by name...">
            </div>
            <div class="filter-group">
                <label for="namespace-filter">Namespace</label>
                <input type="text" id="namespace-filter" class="filter-input" placeholder="Filter by namespace...">
            </div>
            <div class="filter-group">
                <label for="permission-filter">Permission</label>
                <input type="text" id="permission-filter" class="filter-input" placeholder="Filter by permission...">
            </div>
        </div>

        <!-- Updated Table -->
        <table id="permissions-table">
            <thead>
                <tr>
                    <th>Type</th>
                    <th>Name</th>
                    <th>Namespace</th>
                    <th>Role</th>
                    <th>Permissions</th>
                </tr>
            </thead>
            <tbody>
                {{range .}}
                <tr>
                    <td>{{.SubjectType}}</td>
                    <td>{{.SubjectName}}</td>
                    <td>{{.Namespace}}</td>
                    <td>{{.Role}}</td>
                    <td>
                        <div class="permissions-cell">
                            <button class="permissions-button" onclick="togglePermissions(this)">
                                Permissions <span class="permissions-count">{{len .Permissions}}</span>
                            </button>
                            <div class="permissions-list" style="display: none;">
                                {{$grouped := groupPermissions .Permissions}}
                                {{range $group, $perms := $grouped}}
                                    {{if $perms}}
                                    <div class="permission-group">
                                        <div class="group-label">{{$group}}</div>
                                        <div class="group-permissions">
                                            {{range $perms}}
                                                <span class="permission-tag {{getVerbClass .}}">{{.}}</span>
                                            {{end}}
                                        </div>
                                    </div>
                                    {{end}}
                                {{end}}
                            </div>
                        </div>
                    </td>
                </tr>
                {{end}}
            </tbody>
        </table>
    </div>

    <script>
        // Updated toggle function
        function toggleDropdown() {
            event.preventDefault();
            const dropdown = document.getElementById('presetDropdown');
            if (dropdown.style.display === 'block') {
                dropdown.style.display = 'none';
            } else {
                dropdown.style.display = 'block';
            }
        }

        // Close dropdown when clicking outside
        window.onclick = function(event) {
            if (!event.target.matches('.dropdown-trigger')) {
                const dropdowns = document.getElementsByClassName('dropdown-content');
                for (let dropdown of dropdowns) {
                    if (dropdown.style.display === 'block') {
                        dropdown.style.display = 'none';
                    }
                }
            }
        }

        function filterTable() {
            const filters = {
                type: document.getElementById('type-filter').value.toLowerCase(),
                name: document.getElementById('name-filter').value.toLowerCase(),
                namespace: document.getElementById('namespace-filter').value.toLowerCase(),
                permission: document.getElementById('permission-filter').value.toLowerCase()
            };

            const rows = document.querySelectorAll('#permissions-table tbody tr');
            let visibleCount = 0;
            let uniqueNamespaces = new Set();
            let adminCount = 0;
            
            rows.forEach(row => {
                const cells = row.getElementsByTagName('td');
                let shouldShow = true;

                // Check type
                if (filters.type && !cells[0].textContent.toLowerCase().includes(filters.type)) {
                    shouldShow = false;
                }
                // Check name
                if (filters.name && !cells[1].textContent.toLowerCase().includes(filters.name)) {
                    shouldShow = false;
                }
                // Check namespace
                if (filters.namespace && !cells[2].textContent.toLowerCase().includes(filters.namespace)) {
                    shouldShow = false;
                }
                // Check permissions
                if (filters.permission && !cells[4].textContent.toLowerCase().includes(filters.permission)) {
                    shouldShow = false;
                }

                row.style.display = shouldShow ? '' : 'none';

                if (shouldShow) {
                    visibleCount++;
                    uniqueNamespaces.add(cells[2].textContent.trim());
                    if (cells[4].textContent.includes('*:*')) {
                        adminCount++;
                    }
                }
            });

            // Update stats
            document.getElementById('total-subjects').textContent = visibleCount;
            document.getElementById('total-namespaces').textContent = uniqueNamespaces.size;
            document.getElementById('admin-count').textContent = adminCount;
        }

        function filterByPreset(permission, name, presetName) {
            event.preventDefault();
            
            // Reset all filters first
            resetFilters();
            
            // Set filter values
            if (permission) {
                document.getElementById('permission-filter').value = permission;
            }
            if (name) {
                document.getElementById('name-filter').value = name;
            }
            
            // Apply filters immediately
            filterTable();
            
            // Close dropdown
            document.getElementById('presetDropdown').style.display = 'none';
        }

        function resetFilters() {
            // Clear all filter inputs
            document.querySelectorAll('.filter-input').forEach(input => {
                input.value = '';
            });
            
            // Apply filters immediately
            filterTable();
        }

        // Add event listeners for immediate filtering
        document.addEventListener('DOMContentLoaded', function() {
            // Add input event listeners to all filter inputs
            document.querySelectorAll('.filter-input').forEach(input => {
                input.addEventListener('input', filterTable);
            });

            // Initialize stats
            filterTable();
            
            // Close dropdown when clicking outside
            document.addEventListener('click', function(event) {
                if (!event.target.closest('.preset-dropdown')) {
                    document.getElementById('presetDropdown').style.display = 'none';
                }
            });
        });

        function togglePermissions(button) {
            const permissionsList = button.parentElement.querySelector('.permissions-list');
            if (permissionsList.classList.contains('show')) {
                permissionsList.classList.remove('show');
                permissionsList.style.display = 'none';
            } else {
                permissionsList.classList.add('show');
                permissionsList.style.display = 'flex';
            }
        }

        // Close all permission lists when clicking outside
        document.addEventListener('click', function(event) {
            if (!event.target.closest('.permissions-button')) {
                document.querySelectorAll('.permissions-list').forEach(list => {
                    list.classList.remove('show');
                    list.style.display = 'none';
                });
            }
        });
    </script>
</body>
</html>
`

// Add validation for configuration
func validateConfig(config *Config) error {
	if config.pageSize < 1 {
		return fmt.Errorf("page size must be greater than 0")
	}
	if config.workers < 1 {
		return fmt.Errorf("number of workers must be greater than 0")
	}
	validFormats := map[string]bool{"table": true, "json": true, "csv": true, "html": true}
	if !validFormats[config.outputFormat] {
		return fmt.Errorf("invalid output format: %s", config.outputFormat)
	}
	return nil
}

// Add error handling for template execution
func writeOutput(permissions []SubjectPermissions, config Config) error {
	if config.outputFormat == "html" {
		tmpl := template.New("html").Funcs(template.FuncMap{
			"getVerbClass": func(permission string) string {
				verb := strings.Split(permission, ":")[0]
				return verb
			},
			"groupPermissions": func(permissions []string) map[string][]string {
				groups := map[string][]string{
					"Read Operations":   make([]string, 0),
					"Write Operations":  make([]string, 0),
					"Delete Operations": make([]string, 0),
					"Admin Operations": make([]string, 0),
					"Other Operations":  make([]string, 0),
				}

				for _, perm := range permissions {
					parts := strings.Split(perm, ":")
					if len(parts) < 2 {
						groups["Other Operations"] = append(groups["Other Operations"], perm)
						continue
					}

					verb := parts[0]
					switch {
					case verb == "*":
						groups["Admin Operations"] = append(groups["Admin Operations"], perm)
					case verb == "get" || verb == "list" || verb == "watch":
						groups["Read Operations"] = append(groups["Read Operations"], perm)
					case verb == "create" || verb == "update" || verb == "patch":
						groups["Write Operations"] = append(groups["Write Operations"], perm)
					case verb == "delete":
						groups["Delete Operations"] = append(groups["Delete Operations"], perm)
					default:
						groups["Other Operations"] = append(groups["Other Operations"], perm)
					}
				}

				// Remove empty groups
				result := make(map[string][]string)
				for group, perms := range groups {
					if len(perms) > 0 {
						result[group] = perms
					}
				}

				return result
			},
		})
		
		tmpl, err := tmpl.Parse(htmlTemplate)
		if err != nil {
			return fmt.Errorf("error parsing HTML template: %v", err)
		}
		
		return tmpl.Execute(os.Stdout, permissions)
	}
	switch config.outputFormat {
	case "json":
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(permissions)
	
	case "csv":
		writer := csv.NewWriter(os.Stdout)
		defer writer.Flush()

		// Write header
		if err := writer.Write([]string{"Type", "Name", "Namespace", "Role", "Permissions"}); err != nil {
			return err
		}

		// Write data
		for _, p := range permissions {
			if err := writer.Write([]string{
				p.SubjectType,
				p.SubjectName,
				p.Namespace,
				p.Role,
				strings.Join(p.Permissions, ";"),
			}); err != nil {
				return err
			}
		}
		return nil

	default: // table format
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "TYPE\tNAME\tNAMESPACE\tROLE\tPERMISSIONS")
		for _, p := range permissions {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
				p.SubjectType,
				p.SubjectName,
				p.Namespace,
				p.Role,
				strings.Join(p.Permissions, ", "),
			)
		}
		return w.Flush()
	}
}

// Improved error handling for namespace processing
func processNamespace(ctx context.Context, clientset *kubernetes.Clientset, ns string, config Config) ([]SubjectPermissions, error) {
	fmt.Fprintf(os.Stderr, "Processing namespace: %s\n", ns)
	var results []SubjectPermissions

	// Process RoleBindings
	var continueToken string
	for {
		roleBindings, err := clientset.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{
			Limit:    config.pageSize,
			Continue: continueToken,
		})
		if err != nil {
			return nil, fmt.Errorf("error listing role bindings in namespace %s: %v", ns, err)
		}

		fmt.Fprintf(os.Stderr, "Found %d role bindings in namespace %s\n", len(roleBindings.Items), ns)
		
		// Process RoleBindings
		for _, rb := range roleBindings.Items {
			for _, subject := range rb.Subjects {
				var permissions []string
				
				if rb.RoleRef.Kind == "Role" {
					role, err := clientset.RbacV1().Roles(ns).Get(ctx, rb.RoleRef.Name, metav1.GetOptions{})
					if err != nil {
						fmt.Fprintf(os.Stderr, "Warning: error getting role %s in namespace %s: %v\n", rb.RoleRef.Name, ns, err)
						continue
					}
					permissions = extractPermissions(role.Rules)
				} else if rb.RoleRef.Kind == "ClusterRole" {
					clusterRole, err := clientset.RbacV1().ClusterRoles().Get(ctx, rb.RoleRef.Name, metav1.GetOptions{})
					if err != nil {
						fmt.Fprintf(os.Stderr, "Warning: error getting cluster role %s: %v\n", rb.RoleRef.Name, err)
						continue
					}
					permissions = extractPermissions(clusterRole.Rules)
				}

				results = append(results, SubjectPermissions{
					SubjectType: subject.Kind,
					SubjectName: subject.Name,
					Namespace:   ns,
					Role:        fmt.Sprintf("%s/%s", rb.RoleRef.Kind, rb.RoleRef.Name),
					Permissions: permissions,
				})
			}
		}

		continueToken = roleBindings.Continue
		if continueToken == "" {
			break
		}
	}

	// Process ClusterRoleBindings (only once)
	if config.isFirstRun { // Use config.isFirstRun instead of checking namespaces
		fmt.Fprintf(os.Stderr, "Processing ClusterRoleBindings...\n")
		continueToken = ""
		
		for {
			clusterRoleBindings, err := clientset.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{
				Limit:    config.pageSize,
				Continue: continueToken,
			})
			if err != nil {
				return nil, fmt.Errorf("error listing cluster role bindings: %v", err)
			}

			fmt.Fprintf(os.Stderr, "Found %d cluster role bindings\n", len(clusterRoleBindings.Items))

			// Process ClusterRoleBindings
			for _, crb := range clusterRoleBindings.Items {
				for _, subject := range crb.Subjects {
					// Skip if subject is not in the current namespace (unless it's a ClusterRoleBinding)
					if subject.Namespace != "" && subject.Namespace != ns {
						continue
					}

					clusterRole, err := clientset.RbacV1().ClusterRoles().Get(ctx, crb.RoleRef.Name, metav1.GetOptions{})
					if err != nil {
						fmt.Fprintf(os.Stderr, "Warning: error getting cluster role %s: %v\n", crb.RoleRef.Name, err)
						continue
					}

					results = append(results, SubjectPermissions{
						SubjectType: subject.Kind,
						SubjectName: subject.Name,
						Namespace:   "cluster-wide",
						Role:        fmt.Sprintf("ClusterRole/%s", crb.RoleRef.Name),
						Permissions: extractPermissions(clusterRole.Rules),
					})
				}
			}

			continueToken = clusterRoleBindings.Continue
			if continueToken == "" {
				break
			}
		}
	}

	// Add this before returning results
	fmt.Fprintf(os.Stderr, "Debug processNamespace: Namespace %s has %d results with permissions\n", ns, len(results))
	for _, r := range results {
		fmt.Fprintf(os.Stderr, "  - %s: %v\n", r.SubjectName, r.Permissions)
	}

	return results, nil
}

// Enhanced extractPermissions function to handle more RBAC details
func extractPermissions(rules []rbacv1.PolicyRule) []string {
	var permissions []string
	for _, rule := range rules {
		// Handle API Groups
		apiGroups := rule.APIGroups
		if len(apiGroups) == 0 {
			apiGroups = []string{""}  // core API group
		}

		for _, apiGroup := range apiGroups {
			for _, resource := range rule.Resources {
				for _, verb := range rule.Verbs {
					// Format: verb:apiGroup/resource
					if apiGroup == "" {
						permissions = append(permissions, fmt.Sprintf("%s:%s", verb, resource))
					} else {
						permissions = append(permissions, fmt.Sprintf("%s:%s/%s", verb, apiGroup, resource))
					}
				}
			}
		}

		// Handle non-resource URLs (like /healthz)
		for _, nonResourceURL := range rule.NonResourceURLs {
			for _, verb := range rule.Verbs {
				permissions = append(permissions, fmt.Sprintf("%s:%s", verb, nonResourceURL))
			}
		}
	}
	return permissions
}

// Add this function to your main.go
func split(s string, sep string) []string {
	return strings.Split(s, sep)
}

// Add this function to your template functions
func groupPermissions(permissions []string) map[string][]string {
	groups := map[string][]string{
		"Read Operations":   make([]string, 0),
		"Write Operations":  make([]string, 0),
		"Delete Operations": make([]string, 0),
		"Admin Operations": make([]string, 0),
		"Other Operations":  make([]string, 0),
	}

	for _, perm := range permissions {
		parts := strings.Split(perm, ":")
		if len(parts) < 2 {
			groups["Other Operations"] = append(groups["Other Operations"], perm)
			continue
		}

		verb := parts[0]
		switch {
		case verb == "*":
			groups["Admin Operations"] = append(groups["Admin Operations"], perm)
		case verb == "get" || verb == "list" || verb == "watch":
			groups["Read Operations"] = append(groups["Read Operations"], perm)
		case verb == "create" || verb == "update" || verb == "patch":
			groups["Write Operations"] = append(groups["Write Operations"], perm)
		case verb == "delete":
			groups["Delete Operations"] = append(groups["Delete Operations"], perm)
		default:
			groups["Other Operations"] = append(groups["Other Operations"], perm)
		}
	}

	// Remove empty groups
	result := make(map[string][]string)
	for group, perms := range groups {
		if len(perms) > 0 {
			result[group] = perms
		}
	}

	return result
}

// Add this function to your Go code
func getVerbClass(permission string) string {
	verb := strings.Split(permission, ":")[0]
	return verb
}

func main() {
	// Parse command line flags
	config := Config{}
	flag.StringVar(&config.outputFormat, "format", "table", "Output format (table, json, csv, html)")
	flag.Int64Var(&config.pageSize, "page-size", 500, "Number of items per page")
	flag.IntVar(&config.workers, "workers", 5, "Number of concurrent workers")
	namespacesFlag := flag.String("namespaces", "", "Comma-separated list of namespaces to process")
	flag.Parse()

	// Validate configuration
	if err := validateConfig(&config); err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	if *namespacesFlag != "" {
		config.namespaces = strings.Split(*namespacesFlag, ",")
	}

	// Create context with cancellation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Load kubernetes config
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		homeDir, err := os.UserHomeDir()
		if err == nil {
			kubeconfig = filepath.Join(homeDir, ".kube", "config")
		}
	}

	k8sConfig, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error building kubeconfig: %v\n", err)
		os.Exit(1)
	}

	// In main(), after creating k8sConfig:
	k8sConfig.QPS = 20       // Queries per second
	k8sConfig.Burst = 30     // Maximum burst size
	k8sConfig.Timeout = time.Second * 30

	clientset, err := kubernetes.NewForConfig(k8sConfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating Kubernetes client: %v\n", err)
		os.Exit(1)
	}

	// Process namespaces with improved error handling
	var namespaces []string
	if len(config.namespaces) == 0 {
		nsList, err := clientset.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error listing namespaces: %v\n", err)
			os.Exit(1)
		}
		for _, ns := range nsList.Items {
			namespaces = append(namespaces, ns.Name)
		}
	} else {
		namespaces = config.namespaces
	}

	// Create buffered channels
	namespaceChan := make(chan string, len(namespaces))
	resultsChan := make(chan []SubjectPermissions, len(namespaces))
	errorsChan := make(chan error, len(namespaces))

	// Start workers
	var wg sync.WaitGroup
	for i := 0; i < config.workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for ns := range namespaceChan {
				// Set isFirstRun for the first namespace only
				config.isFirstRun = (ns == namespaces[0])
				permissions, err := processNamespace(ctx, clientset, ns, config)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error processing namespace %s: %v\n", ns, err)
					errorsChan <- err
					continue
				}
				if len(permissions) > 0 {
					resultsChan <- permissions
				}
			}
		}(i)
	}

	// Send work to workers
	for _, ns := range namespaces {
		namespaceChan <- ns
	}
	close(namespaceChan)

	// Wait for workers and close channels
	go func() {
		wg.Wait()
		close(resultsChan)
		close(errorsChan)
	}()

	// Collect results and handle errors
	var allPermissions []SubjectPermissions
	var errors []error

	for {
		select {
		case permissions, ok := <-resultsChan:
			if !ok {
				resultsChan = nil
			} else {
				allPermissions = append(allPermissions, permissions...)
			}
		case err, ok := <-errorsChan:
			if !ok {
				errorsChan = nil
			} else {
				errors = append(errors, err)
			}
		}

		if resultsChan == nil && errorsChan == nil {
			break
		}
	}

	// Log errors if any
	for _, err := range errors {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	}

	// Write output
	if err := writeOutput(allPermissions, config); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing output: %v\n", err)
		os.Exit(1)
	}
}
