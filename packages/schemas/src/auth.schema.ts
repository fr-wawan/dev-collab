import { z } from "zod";

export const registerSchema = z.object({
  name: z
    .string()
    .min(1, "Name is required")
    .max(100, "Name must be less than 100 characters"),
  email: z
    .email("Invalid email address")
    .max(255, "Email must be less than 255 characters"),
  password: z.regex(
    /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/,
    "Password must be at least 8 characters long and include uppercase letters, lowercase letters, numbers, and special characters",
  ),
  password_confirmation: z.string().min(1, "Password confirmation is required"),
});

export type RegisterDto = z.infer<typeof registerSchema>;
