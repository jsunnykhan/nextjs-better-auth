export interface AuthTokenData {
  access_token: string;
  access_expires: string | Date;
  refresh_token: string;
  refresh_expire: string | Date;
  token_type: "Bearer";
}

export interface UserPermission {
  path: string;
  methods: string[];
}

export interface UserRole {
  name: string;
  slug: string;
  domain: string;
  permissions: UserPermission[];
}

export interface AuthMeData {
  name: string;
  division: string;
  department: string;
  team: string;
  status: string;
  ticket_no: string;
  email: string;
  username: string;
  role: UserRole;
}

export interface ApiResponse<T> {
  success: boolean;
  code: number;
  message?: string;
  data: T;
}
