import axios, { AxiosInstance } from 'axios'
import { Project, Alert, ScanRun, Hypothesis, Proof, Refutation, Verdict, Evidence, Report, AnalyticsSummary } from '@/types'

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000'

class ApiService {
  private client: AxiosInstance

  constructor() {
    this.client = axios.create({
      baseURL: `${API_BASE_URL}/api/v1`,
      headers: {
        'Content-Type': 'application/json',
      },
    })

    this.client.interceptors.request.use((config) => {
      const token = localStorage.getItem('token')
      if (token) {
        config.headers.Authorization = `Bearer ${token}`
      }
      return config
    })
  }

  setToken(token: string) {
    localStorage.setItem('token', token)
    this.client.defaults.headers.common['Authorization'] = `Bearer ${token}`
  }

  // Auth
  async login(username: string, password: string) {
    const formData = new FormData()
    formData.append('username', username)
    formData.append('password', password)
    const response = await this.client.post('/auth/token', formData)
    return response.data
  }

  // Projects
  async getProjects() {
    const response = await this.client.get('/projects/')
    return response.data
  }

  async createProject(data: Partial<Project>) {
    const response = await this.client.post('/projects/', data)
    return response.data
  }

  async getProject(id: string) {
    const response = await this.client.get(`/projects/${id}`)
    return response.data
  }

  async updateProject(id: string, data: Partial<Project>) {
    const response = await this.client.put(`/projects/${id}`, data)
    return response.data
  }

  async deleteProject(id: string) {
    await this.client.delete(`/projects/${id}`)
  }

  // Scans
  async getScans(projectId?: string) {
    const params = projectId ? { project_id: projectId } : {}
    const response = await this.client.get('/scans/', { params })
    return response.data
  }

  async createScan(data: Partial<ScanRun>) {
    const response = await this.client.post('/scans/', data)
    return response.data
  }

  // Alerts
  async getAlerts(projectId?: string, state?: string, cwe?: string) {
    const params: any = {}
    if (projectId) params.project_id = projectId
    if (state) params.state = state
    if (cwe) params.cwe = cwe
    const response = await this.client.get('/alerts/', { params })
    return response.data
  }

  async getAlert(id: string) {
    const response = await this.client.get(`/alerts/${id}`)
    return response.data
  }

  async updateAlert(id: string, data: Partial<Alert>) {
    const response = await this.client.put(`/alerts/${id}`, data)
    return response.data
  }

  // Hypothesis
  async getHypothesis(alertId: string) {
    const response = await this.client.get(`/alerts/${alertId}/hypothesis`)
    return response.data
  }

  // Proof
  async getProof(alertId: string) {
    const response = await this.client.get(`/alerts/${alertId}/proof`)
    return response.data
  }

  // Refutation
  async getRefutation(alertId: string) {
    const response = await this.client.get(`/alerts/${alertId}/refutation`)
    return response.data
  }

  // Verdict
  async getVerdict(alertId: string) {
    const response = await this.client.get(`/alerts/${alertId}/verdict`)
    return response.data
  }

  // Evidence
  async getEvidence(alertId?: string) {
    const params: any = {}
    if (alertId) params.owner_id = alertId
    const response = await this.client.get('/evidence/', { params })
    return response.data
  }

  async createEvidence(data: Partial<Evidence>) {
    const response = await this.client.post('/evidence/', data)
    return response.data
  }

  // Replay
  async replayProof(alertId: string, projectId?: string, commitSha?: string) {
    const response = await this.client.post('/orchestrator/workflow/replay-proof', {
      alert_id: alertId,
      project_id: projectId,
      commit_sha: commitSha || '',
    })
    return response.data
  }

  // Orchestrator
  async transitionAlert(alertId: string, action: string, _actor?: string, _details?: any) {
    const response = await this.client.post('/orchestrator/process', {
      alert_id: alertId,
      action,
    })
    return response.data
  }

  async getAlertState(alertId: string) {
    const response = await this.client.get(`/orchestrator/state/${alertId}`)
    return response.data
  }

  // Reports
  async getReports(projectId?: string, alertId?: string) {
    const params: any = {}
    if (projectId) params.project_id = projectId
    if (alertId) params.alert_id = alertId
    const response = await this.client.get('/reports/', { params })
    return response.data
  }

  async createReport(data: Partial<Report>) {
    const response = await this.client.post('/reports/', data)
    return response.data
  }

  // Analytics
  async getAnalytics(projectId?: string) {
    const params = projectId ? { project_id: projectId } : {}
    const response = await this.client.get('/analytics/summary', { params })
    return response.data
  }

  async getCalibration(projectId?: string) {
    const params = projectId ? { project_id: projectId } : {}
    const response = await this.client.get('/analytics/calibration', { params })
    return response.data
  }

  async getVerdictDistribution(projectId?: string) {
    const params = projectId ? { project_id: projectId } : {}
    const response = await this.client.get('/analytics/verdicts', { params })
    return response.data
  }

  async getCWEDistribution(projectId?: string) {
    const params = projectId ? { project_id: projectId } : {}
    const response = await this.client.get('/analytics/cwe', { params })
    return response.data
  }

  // MCP
  async getMCPServers() {
    const response = await this.client.get('/mcp/servers')
    return response.data
  }

  async checkMCPHealth(serverName: string) {
    const response = await this.client.get(`/mcp/servers/${serverName}/health`)
    return response.data
  }
}

export const api = new ApiService()